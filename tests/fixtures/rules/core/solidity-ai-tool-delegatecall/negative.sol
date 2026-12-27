pragma solidity ^0.8.20;

contract FixedTool {
    function run(address target) external returns (bool) {
        return target.call{value: 0}("");
    }
}
