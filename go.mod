module github.com/easyssl-io/easyssl-agent

go 1.26.11

require github.com/easyssl-io/easyssl-contract v0.2.4

// TODO: drop this replace and require easyssl-contract v0.2.5 once it is
// released, which this branch's merge does: key sharing needs its new types.
replace github.com/easyssl-io/easyssl-contract => ../contract
