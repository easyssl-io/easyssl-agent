module github.com/easyssl-io/easyssl-agent

go 1.26.12

require github.com/easyssl-io/easyssl-contract v0.2.9

// TODO: drop this replace and require easyssl-contract v0.2.10 once it is
// released, which this branch's merge does: the Agent's names are in it.
replace github.com/easyssl-io/easyssl-contract => ../contract
