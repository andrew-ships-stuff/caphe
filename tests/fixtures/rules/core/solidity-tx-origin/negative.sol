// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Fixtures {
    address owner;

    function withdraw() public {
        require(msg.sender == owner, "not owner");
    }
}