// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ReportAnchor
/// @notice Append-only registry of Merkle roots over batches of detection reports.
/// @dev Deliberately not upgradeable and without any delete/update function: an
///      admin able to change history would defeat the purpose. What this contract
///      proves is that a report existed, unchanged, by `anchoredAt`. It does NOT
///      prove that the report was true when it was written.
///
///      Leaf:  keccak256(bytes.concat(keccak256(abi.encode(sequence, contentHash))))
///      Node:  keccak256(sorted(a, b)); an odd node is promoted, never duplicated.
///      Double hashing the leaf keeps leaves and internal nodes in separate
///      domains, so an internal node cannot be presented as a report.
contract ReportAnchor {
    struct Batch {
        bytes32 root;
        uint64 firstSeq;
        uint32 count;
        uint64 anchoredAt;
        uint64 blockNumber;
    }

    address public owner;
    address public pendingOwner;
    mapping(address => bool) public isAnchorer;

    /// @notice Sequence number the next batch must start with.
    uint64 public nextSeq = 1;

    Batch[] private _batches;

    event BatchAnchored(
        uint256 indexed batchId, bytes32 indexed root, uint64 firstSeq, uint32 count, address anchorer
    );
    event AnchorerSet(address indexed account, bool allowed);
    event OwnershipTransferStarted(address indexed from, address indexed to);
    event OwnershipTransferred(address indexed from, address indexed to);

    error NotOwner();
    error NotPendingOwner();
    error NotAnchorer();
    error ZeroRoot();
    error ZeroAddress();
    error EmptyBatch();
    error SequenceGap(uint64 expected, uint64 given);
    error UnknownBatch(uint256 batchId);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address anchorer) {
        if (anchorer == address(0)) revert ZeroAddress();
        owner = msg.sender;
        isAnchorer[anchorer] = true;
        emit OwnershipTransferred(address(0), msg.sender);
        emit AnchorerSet(anchorer, true);
    }

    /// @notice Record one batch. Sequence numbers must be contiguous across
    ///         batches, so a report cannot be skipped without leaving a gap.
    function anchor(bytes32 root, uint64 firstSeq, uint32 count) external returns (uint256 batchId) {
        if (!isAnchorer[msg.sender]) revert NotAnchorer();
        if (root == bytes32(0)) revert ZeroRoot();
        if (count == 0) revert EmptyBatch();
        if (firstSeq != nextSeq) revert SequenceGap(nextSeq, firstSeq);

        nextSeq = firstSeq + count;
        batchId = _batches.length;
        _batches.push(Batch(root, firstSeq, count, uint64(block.timestamp), uint64(block.number)));
        emit BatchAnchored(batchId, root, firstSeq, count, msg.sender);
    }

    /// @notice True if the report (sequence, contentHash) belongs to the batch.
    function verify(uint256 batchId, uint64 sequence, bytes32 contentHash, bytes32[] calldata proof)
        external
        view
        returns (bool)
    {
        Batch storage b = _get(batchId);
        if (sequence < b.firstSeq || sequence >= b.firstSeq + b.count) return false;

        bytes32 h = leafHash(sequence, contentHash);
        for (uint256 i = 0; i < proof.length; ++i) {
            bytes32 p = proof[i];
            h = h < p ? keccak256(abi.encodePacked(h, p)) : keccak256(abi.encodePacked(p, h));
        }
        return h == b.root;
    }

    function leafHash(uint64 sequence, bytes32 contentHash) public pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(abi.encode(sequence, contentHash))));
    }

    function getBatch(uint256 batchId) external view returns (Batch memory) {
        return _get(batchId);
    }

    function batchCount() external view returns (uint256) {
        return _batches.length;
    }

    function setAnchorer(address account, bool allowed) external onlyOwner {
        if (account == address(0)) revert ZeroAddress();
        isAnchorer[account] = allowed;
        emit AnchorerSet(account, allowed);
    }

    /// @dev Two steps, so a typo cannot hand ownership to a dead address.
    function transferOwnership(address to) external onlyOwner {
        pendingOwner = to;
        emit OwnershipTransferStarted(owner, to);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotPendingOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }

    function _get(uint256 batchId) private view returns (Batch storage) {
        if (batchId >= _batches.length) revert UnknownBatch(batchId);
        return _batches[batchId];
    }
}
