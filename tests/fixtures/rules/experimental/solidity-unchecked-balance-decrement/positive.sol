// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vault {
    mapping(address => uint256) balances;

    function debit(uint256 amount) public {
        unchecked { balances[msg.sender] -= amount; }
    }
}
