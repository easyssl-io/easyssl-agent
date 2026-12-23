package pluginmgr

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/easyssl-io/easyssl-agent/internal/msg"
	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-contract/plugincontract"
)

// MaxDiscoverRead bounds how much of a discover answer this Agent reads, far
// above what it forwards so that a large host's answer can still be trimmed.
// Past it the Plugin is most likely broken and printing without end, and the
// Agent's memory must stay bounded, so the answer is refused and the Plugin
// reported unobserved. It is the Server's bound on a whole inventory report.
const MaxDiscoverRead = 4 << 20

// MaxForwardedDiscover bounds the discover answer this Agent forwards for one
// Plugin. It holds plugincontract.MaxDiscoveredTargets installation points,
// each with its leaf and an intermediate, since what does not fit is left out
// of every report alike. Three Plugins at the bound stay inside the Server's
// 4 MiB on one inventory report, which it refuses whole past that.
const MaxForwardedDiscover = 1 << 20

const (
	// maxNamed is how many of the installation points left out a warning names.
	maxNamed = 10
	// maxNameRunes shortens each name, so the warning stays readable and
	// inside the Server's bound on one warning.
	maxNameRunes = 100
	// warningRoom is set aside for this Agent's own warnings when choosing how
	// many installation points fit, so the answer rarely needs assembling twice.
	warningRoom = 16 << 10
)

// trimDiscover keeps a discover answer within the contract's bounds and
// MaxForwardedDiscover by leaving out whole installation points, never part of
// one, and says so in a warning per reason at the head of the answer's
// warnings, where the Server's cut on their number cannot reach them. In
// order, it leaves out an installation point with more than
// plugincontract.MaxReferences references, every one past
// plugincontract.MaxDiscoveredTargets, then from the end, in the Plugin's
// order, those that do not fit limit. A Plugin may be anyone's, so this is done
// here rather than trusted to each Plugin. An answer that needs none of it is
// returned byte for byte; the installation points kept always are, so a field
// a newer Plugin adds still reaches the Server.
func trimDiscover(decls []plugincontract.SettingDeclaration, raw []byte, limit int) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, err
	}
	var points []json.RawMessage
	if t := top["discoveredTargets"]; len(t) > 0 && string(t) != "null" {
		if err := json.Unmarshal(t, &points); err != nil {
			return nil, err
		}
	}
	naming := nameSetting(decls)
	var kept []json.RawMessage
	var keptNames, tooManyReferences, pastCount []string
	for i, p := range points {
		var t struct {
			Settings   map[string]string `json:"settings"`
			References []json.RawMessage `json:"references"`
		}
		if err := json.Unmarshal(p, &t); err != nil {
			return nil, fmt.Errorf("discovered Target %d: %w", i, err)
		}
		name := shortName(t.Settings[naming], i)
		switch {
		case len(t.References) > plugincontract.MaxReferences:
			tooManyReferences = append(tooManyReferences, name)
		case len(kept) == plugincontract.MaxDiscoveredTargets:
			pastCount = append(pastCount, name)
		default:
			kept = append(kept, p)
			keptNames = append(keptNames, name)
		}
	}
	if len(raw) <= limit && len(tooManyReferences) == 0 && len(pastCount) == 0 {
		return raw, nil
	}
	base, err := assembleDiscover(top, nil, nil)
	if err != nil {
		return nil, err
	}
	// The longest run from the start that fits, counting each installation
	// point as printed, which is never shorter than as forwarded.
	n, size := 0, len(base)+warningRoom
	for _, p := range kept {
		if size+len(p)+1 > limit {
			break
		}
		size += len(p) + 1
		n++
	}
	for ; ; n-- {
		var warnings []l10n.Text
		if len(tooManyReferences) > 0 {
			warnings = append(warnings, msg.Text("plugin.discover.dropped.references",
				"Not reported, since each is named by more than {max} configuration lines, the most one installation point may carry: {names} ({count} in all).",
				"max", plugincontract.MaxReferences, "names", nameList(tooManyReferences), "count", len(tooManyReferences)))
		}
		if len(pastCount) > 0 {
			warnings = append(warnings, msg.Text("plugin.discover.dropped.count",
				"Not reported, since one answer carries at most {max} installation points: {names} ({count} in all).",
				"max", plugincontract.MaxDiscoveredTargets, "names", nameList(pastCount), "count", len(pastCount)))
		}
		if n < len(kept) {
			warnings = append(warnings, msg.Text("plugin.discover.dropped.size",
				"Not reported, since the answer would pass {bytes} bytes, the most this Agent forwards for one Plugin: {names} ({count} in all).",
				"bytes", limit, "names", nameList(keptNames[n:]), "count", len(kept)-n))
		}
		out, err := assembleDiscover(top, kept[:n], warnings)
		if err != nil {
			return nil, err
		}
		if len(out) <= limit || n == 0 {
			return out, nil
		}
	}
}

// assembleDiscover is the answer top with points as its installation points
// and warnings ahead of the Plugin's own.
func assembleDiscover(top map[string]json.RawMessage, points []json.RawMessage, warnings []l10n.Text) ([]byte, error) {
	out := make(map[string]json.RawMessage, len(top))
	for k, v := range top {
		out[k] = v
	}
	if points == nil {
		points = []json.RawMessage{}
	}
	b, err := json.Marshal(points)
	if err != nil {
		return nil, err
	}
	out["discoveredTargets"] = b
	var own []json.RawMessage
	if w := top["warnings"]; len(w) > 0 && string(w) != "null" {
		if err := json.Unmarshal(w, &own); err != nil {
			return nil, err
		}
	}
	all := make([]json.RawMessage, 0, len(warnings)+len(own))
	for _, w := range warnings {
		b, err := json.Marshal(w)
		if err != nil {
			return nil, err
		}
		all = append(all, b)
	}
	all = append(all, own...)
	if b, err = json.Marshal(all); err != nil {
		return nil, err
	}
	out["warnings"] = b
	return json.Marshal(out)
}

// nameSetting is the setting an installation point is named by in a warning:
// the summary setting, else the first identity setting by key, the one the
// Server composes a key from first.
func nameSetting(decls []plugincontract.SettingDeclaration) string {
	if k := plugincontract.SummarySetting(decls); k != "" {
		return k
	}
	var identity []string
	for _, d := range decls {
		if d.Identity {
			identity = append(identity, d.Key)
		}
	}
	if len(identity) == 0 {
		return ""
	}
	sort.Strings(identity)
	return identity[0]
}

// shortName is an installation point's name as a warning shows it: its value
// set as code, or its position in the answer when it has none. A long value
// keeps its end, where a path's file name tells one point from another.
func shortName(value string, i int) string {
	if value == "" {
		return fmt.Sprintf("#%d", i+1)
	}
	value = strings.ReplaceAll(value, "`", "'")
	if r := []rune(value); len(r) > maxNameRunes {
		value = "…" + string(r[len(r)-maxNameRunes+1:])
	}
	return "`" + value + "`"
}

// nameList is the first maxNamed names, with an ellipsis when there are more.
func nameList(names []string) string {
	if len(names) > maxNamed {
		return strings.Join(names[:maxNamed], ", ") + ", …"
	}
	return strings.Join(names, ", ")
}
