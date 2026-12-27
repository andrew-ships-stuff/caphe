pragma solidity ^0.8.20;

contract AgentTool {
    function run(address target, bytes calldata data) external {
        (bool ok, bytes memory result) = target.delegatecall(data);
        require(ok, "delegatecall failed");
        result;
    }
}
