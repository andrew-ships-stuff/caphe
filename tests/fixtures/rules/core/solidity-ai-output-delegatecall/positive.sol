pragma solidity ^0.8.20;
contract Fixture {
    function run(address target, bytes calldata modelCallData) external {
        target.delegatecall(modelCallData);
    }
}
