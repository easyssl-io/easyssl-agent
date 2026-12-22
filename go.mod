module github.com/easyssl-io/easyssl-agent

go 1.26.12

require github.com/easyssl-io/easyssl-contract v0.2.8

// TODO: drop this replace and require easyssl-contract v0.2.9 once it is
// released, which this branch's merge does: uninstall needs its new route.
replace github.com/easyssl-io/easyssl-contract => ../contract
