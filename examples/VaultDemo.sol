// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Intentionally flawed sample contract for testing contract-preflight.
contract VaultDemo {
    address public owner;

    function initialize(address newOwner) external {
        owner = newOwner;
    }

    function claim(bytes32[] calldata proof, bytes32 root) external pure returns (bool) {
        if (proof.length > 0) {
            return MerkleProof.verify(proof, root, bytes32(0));
        }
        return true;
    }

    function sweep(address token, address to, uint256 amount) external {
        require(tx.origin == owner, "not owner");
        IERC20(token).transfer(to, amount);
    }
}
