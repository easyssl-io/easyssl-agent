package brand

import "testing"

func TestUse(t *testing.T) {
	t.Cleanup(func() { Use(Names{}) })
	Use(Names{Product: "GoSSL CLM"})
	if !Branded() {
		t.Fatal("a product name alone is not read as a brand")
	}
	Use(Names{Command: "gossl-agent", Product: "GoSSL CLM"})
	if Command() != "gossl-agent" || Product() != "GoSSL CLM" || BinaryPath() != "/usr/local/bin/gossl-agent" {
		t.Fatalf("names = %+v, path %s", Current(), BinaryPath())
	}
	// A configuration edited by hand must not put a path or a line break where
	// a name goes.
	Use(Names{Command: "../../bin/sh", Product: "x\nExecStart=/bin/sh"})
	if Branded() || Current() != (Names{Command: "easyssl-agent", Product: "easySSL"}) {
		t.Fatalf("invalid names read as %+v", Current())
	}
}
