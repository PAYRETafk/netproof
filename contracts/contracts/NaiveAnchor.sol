// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title NaiveAnchor
/// @notice Baseline for the gas comparison (RQ5): one transaction per report.
/// @dev Not used by the system.
contract NaiveAnchor {
    address public immutable anchorer;
    uint64 public nextSeq = 1;
    mapping(uint64 => bytes32) public hashOf;

    event ReportAnchored(uint64 indexed sequence, bytes32 contentHash);

    error NotAnchorer();
    error SequenceGap(uint64 expected, uint64 given);

    constructor() {
        anchorer = msg.sender;
    }

    function anchor(uint64 sequence, bytes32 contentHash) external {
        if (msg.sender != anchorer) revert NotAnchorer();
        if (sequence != nextSeq) revert SequenceGap(nextSeq, sequence);
        nextSeq = sequence + 1;
        hashOf[sequence] = contentHash;
        emit ReportAnchored(sequence, contentHash);
    }
}
