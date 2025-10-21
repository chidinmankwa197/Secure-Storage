# DecentralStore: Distributed Encrypted Storage Network

## Overview

DecentralStore is a decentralized storage system implemented as a Clarity smart contract for the Stacks blockchain. It provides secure, distributed data storage using cryptographic sharding, multi-node replication, and a reputation-based node management system.

## Key Features

- **Encrypted Data Sharding**: Store encrypted data shards with cryptographic integrity verification
- **Multi-Node Replication**: Configurable replication across 5-15 storage nodes for redundancy
- **Reputation System**: Dynamic node reputation scoring based on performance and reliability
- **Tiered Service Levels**: Standard, Premium, and Enterprise service tiers with varying costs
- **Access Control**: Grant temporary, time-limited access to stored data shards
- **Data Migration**: Move shards between storage nodes while maintaining integrity
- **Collateral Staking**: Node operators stake STX tokens to ensure reliable service

## Contract Constants

### Storage Fees
- Minimum storage fee: 750 microSTX
- Maximum storage fee: 7,500 microSTX
- Cost per gigabyte: 15 microSTX

### Shard Configuration
- Maximum shard size: 2,097,152 bytes (2MB)
- Minimum replicas: 5 nodes
- Maximum replicas: 15 nodes

### Reputation System
- Initial reputation: 150 points
- Maximum reputation: 1,500 points
- Reputation increase per success: 15 points
- Reputation decrease per failure: 8 points

### Security
- Encryption key length: 256 bits
- Required key size: 32-64 bytes
- Checksum size: 32 bytes

## Core Functions

### Storage Node Management

#### register-storage-node
Registers a new storage node in the network.

**Parameters:**
- `collateral-deposit` (uint): Amount of STX to stake as collateral
- `service-tier` (string-ascii 20): Service tier level (standard/premium/enterprise)
- `has-certification` (bool): Whether node has advanced certification

**Collateral Requirements:**
- Standard: 1,000 microSTX
- Premium: 2,500 microSTX
- Enterprise: 5,000 microSTX (requires certification)

**Returns:** `(ok true)` on success

#### withdraw-node-collateral
Allows node operators to withdraw staked collateral.

**Parameters:**
- `withdrawal-amount` (uint): Amount to withdraw
- `force-immediate-exit` (bool): Whether to force immediate withdrawal (incurs 10% penalty)

**Reputation Requirements:**
- Normal withdrawal: 750 reputation minimum
- Forced withdrawal: 300 reputation minimum

**Returns:** `(ok final-withdrawal-amount)`

### Data Storage Operations

#### store-encrypted-shard
Stores an encrypted data shard with metadata.

**Parameters:**
- `shard-identifier` (buff 32): Unique 32-byte identifier for the shard
- `data-size` (uint): Size of data in bytes
- `encryption-key` (buff 64): Encryption key (32-64 bytes)
- `data-checksum` (buff 32): Data integrity checksum
- `desired-replica-count` (uint): Number of replicas (5-15)

**Cost Calculation:**
- Standard tier: data-size × 15 microSTX
- Premium tier: data-size × 30 microSTX
- Enterprise tier: data-size × 45 microSTX

**Returns:** `(ok shard-identifier)`

#### migrate-data-shard
Migrates a shard to new storage nodes.

**Parameters:**
- `shard-identifier` (buff 32): Shard to migrate
- `new-storage-nodes` (list 5 principal): New node addresses
- `migration-rationale` (string-ascii 100): Reason for migration

**Returns:** `(ok true)`

### Reputation Management

#### adjust-node-reputation
Updates node reputation based on operation results.

**Parameters:**
- `node-address` (principal): Node to update
- `shard-identifier` (buff 32): Related shard
- `operation-succeeded` (bool): Whether operation was successful
- `performance-bonus` (uint): Additional bonus points (max 50)

**Returns:** `(ok true)`

### Access Control

#### grant-temporary-shard-access
Grants time-limited access to a shard for another user.

**Parameters:**
- `shard-identifier` (buff 32): Shard to share
- `recipient-address` (principal): User receiving access
- `access-level` (string-ascii 20): Permission level (read-only/read-write/admin/full-access)
- `duration-in-blocks` (uint): Access duration (max 1,051,200 blocks)

**Returns:** `(ok true)`

## Read-Only Functions

#### get-shard-metadata
Retrieves metadata for a shard owned by the caller.

**Parameters:**
- `shard-identifier` (buff 32): Shard identifier

**Returns:** Optional shard metadata including size, encryption key, checksum, and node list

#### get-node-performance-summary
Provides comprehensive analytics for a storage node.

**Parameters:**
- `node-address` (principal): Node to query

**Returns:** Optional summary including:
- Reputation score
- Operation success rate
- Total operations completed
- Service tier
- Certification status
- Days since last activity

#### get-network-status-summary
Provides system-wide health and usage statistics.

**Returns:**
- Active node count
- Total storage in gigabytes
- Completed migrations
- Blocks since contract deployment

#### verify-data-integrity
Verifies data integrity by comparing checksums.

**Parameters:**
- `shard-identifier` (buff 32): Shard to verify
- `provided-checksum` (buff 32): Checksum to compare

**Returns:** `(some true)` if checksums match, `(some false)` otherwise

## Error Codes

- `ERR-UNAUTHORIZED-ACCESS (200)`: Caller lacks required permissions
- `ERR-SHARD-SIZE-EXCEEDED (201)`: Data exceeds maximum shard size
- `ERR-INSUFFICIENT-PAYMENT (202)`: Payment below required amount
- `ERR-DUPLICATE-SHARD (203)`: Shard already exists
- `ERR-INVALID-INPUT (204)`: Invalid parameter provided
- `ERR-SHARD-NOT-FOUND (205)`: Requested shard does not exist
- `ERR-NODE-NOT-REGISTERED (206)`: Node not found in registry
- `ERR-REPUTATION-TOO-LOW (207)`: Insufficient reputation for operation
- `ERR-REPLICA-LIMIT-VIOLATED (208)`: Replica count outside valid range
- `ERR-SYNCHRONIZATION-ERROR (209)`: Node synchronization failed
- `ERR-DATA-INTEGRITY-FAILED (210)`: Checksum verification failed

## Usage Examples

### Registering as a Storage Node

```clarity
(contract-call? .decentralstore register-storage-node 
  u2500 
  "premium" 
  false)
```

### Storing Encrypted Data

```clarity
(contract-call? .decentralstore store-encrypted-shard
  0x1234567890abcdef... ;; 32-byte shard identifier
  u1048576 ;; 1MB data size
  0xabcdef... ;; encryption key (32-64 bytes)
  0x9876543210fedcba... ;; 32-byte checksum
  u7) ;; 7 replicas
```

### Granting Temporary Access

```clarity
(contract-call? .decentralstore grant-temporary-shard-access
  0x1234567890abcdef... ;; shard identifier
  'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7 ;; recipient
  "read-only"
  u1440) ;; 1440 blocks (~10 days)
```

## Security Considerations

- All data should be encrypted client-side before storing shards
- Encryption keys stored on-chain are for coordination only
- Shard identifiers should be cryptographically random
- Node operators must maintain sufficient collateral
- Regular reputation monitoring recommended for node health
- Implement client-side checksum verification after retrieval

## Network Requirements

- Minimum 5 storage nodes recommended for basic redundancy
- Enterprise applications should use 10+ replicas
- Monitor node reputation scores regularly
- Plan for periodic shard migration to maintain optimal distribution