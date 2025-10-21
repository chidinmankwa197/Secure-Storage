;; DecentralStore: Distributed Encrypted Storage Network with Reputation Based Node Management
;; A decentralized storage system using cryptographic sharding, multi-node replication,
;; and trust-based guardian node selection for secure data persistence

;; Contract deployer principal
(define-constant contract-owner tx-sender)

;; Storage fee boundaries in microSTX
(define-constant minimum-storage-fee u750)
(define-constant maximum-storage-fee u7500)

;; Cost calculation parameters
(define-constant storage-cost-per-gigabyte u15)
(define-constant maximum-shard-size-bytes u2097152)

;; Node reputation system thresholds
(define-constant initial-reputation-score u150)
(define-constant maximum-reputation-score u1500)
(define-constant reputation-increase-amount u15)
(define-constant reputation-decrease-amount u8)

;; Replication configuration limits
(define-constant minimum-replica-count u5)
(define-constant maximum-replica-count u15)

;; Security specifications
(define-constant encryption-key-bit-length u256)

;; Error codes for access and authorization
(define-constant ERR-UNAUTHORIZED-ACCESS (err u200))
(define-constant ERR-SHARD-SIZE-EXCEEDED (err u201))
(define-constant ERR-INSUFFICIENT-PAYMENT (err u202))
(define-constant ERR-DUPLICATE-SHARD (err u203))
(define-constant ERR-INVALID-INPUT (err u204))
(define-constant ERR-SHARD-NOT-FOUND (err u205))
(define-constant ERR-NODE-NOT-REGISTERED (err u206))
(define-constant ERR-REPUTATION-TOO-LOW (err u207))
(define-constant ERR-REPLICA-LIMIT-VIOLATED (err u208))
(define-constant ERR-SYNCHRONIZATION-ERROR (err u209))
(define-constant ERR-DATA-INTEGRITY-FAILED (err u210))

;; Storage for encrypted data shards with metadata
;; Maps composite key of shard identifier and owner to shard details
(define-map encrypted-data-shards
  {
    shard-identifier: (buff 32),
    owner-address: principal
  }
  {
    data-size-bytes: uint,
    encryption-key: (buff 64),
    creation-block-height: uint,
    current-node-count: uint,
    storage-node-list: (list 15 principal),
    data-checksum: (buff 32),
    total-access-count: uint,
    most-recent-access-block: uint
  }
)

;; Registry of storage nodes with performance metrics
;; Tracks each node's capacity, reliability, and reputation
(define-map storage-node-registry
  principal
  {
    available-storage-capacity: uint,
    successful-operation-count: uint,
    failed-operation-count: uint,
    current-reputation-score: uint,
    last-status-update-block: uint,
    collateral-amount: uint,
    service-tier-level: (string-ascii 20),
    has-advanced-certification: bool
  }
)

;; Network-wide performance metrics and statistics
;; Aggregates data about system usage and trends
(define-map system-performance-metrics
  { 
    metric-identifier: (string-ascii 30) 
  }
  {
    accumulated-value: uint,
    last-modification-block: uint,
    value-trend-indicator: (string-ascii 10)
  }
)

;; Permission management for shard access control
;; Defines who can access which shards and with what permissions
(define-map shard-access-control
  { 
    shard-identifier: (buff 32), 
    authorized-user: principal 
  }
  {
    access-level: (string-ascii 20),
    permission-granted-block: uint,
    permission-expiration-block: uint,
    permission-grantor: principal
  }
)

;; Ensures reputation score stays within valid bounds (0 to maximum)
;; Returns capped score if it exceeds maximum threshold
(define-private (cap-reputation-at-maximum (score-value uint))
  (if (> score-value maximum-reputation-score)
    maximum-reputation-score
    score-value)
)

;; Prevents reputation score from going below zero
;; Returns zero if calculation would result in negative value
(define-private (prevent-negative-reputation (score-value uint))
  (if (< score-value u0)
    u0
    score-value)
)

;; Validates that shard identifier is exactly 32 bytes
;; Required for cryptographic hash integrity
(define-private (is-valid-shard-identifier (identifier (buff 32)))
  (and
    (> (len identifier) u0)
    (is-eq (len identifier) u32)
  )
)

;; Validates encryption key meets minimum security requirements
;; Must be between 32 and 64 bytes for adequate protection
(define-private (is-valid-encryption-key (key-data (buff 64)))
  (and
    (> (len key-data) u0)
    (<= (len key-data) u64)
    (>= (len key-data) u32)
  )
)

;; Validates checksum format is exactly 32 bytes
;; Required for data integrity verification
(define-private (is-valid-checksum (checksum-data (buff 32)))
  (and
    (> (len checksum-data) u0)
    (is-eq (len checksum-data) u32)
  )
)

;; Validates access level is a recognized permission type
;; Ensures only valid permission strings are stored
(define-private (is-valid-access-level (level (string-ascii 20)))
  (or
    (is-eq level "read-only")
    (is-eq level "read-write")
    (is-eq level "admin")
    (is-eq level "full-access")
  )
)

;; Checks if a storage node is registered in the system
;; Returns true if node exists in registry
(define-private (is-node-registered (node-address principal))
  (is-some (map-get? storage-node-registry node-address))
)

;; Validates that a principal is not the zero address or contract address
;; Ensures valid principal addresses for access control
(define-private (is-valid-principal (address principal))
  (and
    (not (is-eq address contract-owner))
    (not (is-eq address (as-contract tx-sender)))
  )
)

;; Calculates storage cost based on data size and service tier
;; Premium and enterprise tiers have multiplier applied to base cost
(define-private (compute-storage-fee (data-size uint) (service-tier (string-ascii 20)))
  (let ((base-fee-amount (* data-size storage-cost-per-gigabyte)))
    (if (is-eq service-tier "premium")
      (* base-fee-amount u2)
      (if (is-eq service-tier "enterprise")
        (* base-fee-amount u3)
        base-fee-amount)
    )
  )
)

;; Registers a new storage node with collateral and service tier
;; Requires minimum stake based on tier level, validates certification for enterprise
(define-public (register-storage-node
                (collateral-deposit uint)
                (service-tier (string-ascii 20))
                (has-certification bool))
  (begin
    ;; Calculate minimum required stake based on selected service tier
    (let ((required-minimum-stake (if (is-eq service-tier "enterprise") u5000
                                   (if (is-eq service-tier "premium") u2500 u1000))))
      (asserts! (>= collateral-deposit required-minimum-stake) ERR-INSUFFICIENT-PAYMENT)
    )
    
    ;; Prevent duplicate node registration
    (asserts!
      (is-none (map-get? storage-node-registry tx-sender))
      ERR-UNAUTHORIZED-ACCESS
    )
    
    ;; Enterprise tier requires advanced certification
    (asserts!
      (or (not (is-eq service-tier "enterprise")) has-certification)
      ERR-INVALID-INPUT
    )
    
    ;; Transfer collateral to contract for security
    (try! (stx-transfer? collateral-deposit tx-sender (as-contract tx-sender)))
    
    ;; Create node registry entry with initial values
    (map-set storage-node-registry
      tx-sender
      {
        available-storage-capacity: u0,
        successful-operation-count: u0,
        failed-operation-count: u0,
        current-reputation-score: initial-reputation-score,
        last-status-update-block: block-height,
        collateral-amount: collateral-deposit,
        service-tier-level: service-tier,
        has-advanced-certification: has-certification
      }
    )
    
    ;; Update network statistics
    (update-performance-metric "total-nodes" u1 "increasing")
    (ok true)
  )
)

;; Stores an encrypted data shard with specified replication factor
;; Validates inputs, checks for duplicates, processes payment, and creates shard entry
(define-public (store-encrypted-shard
                (shard-identifier (buff 32))
                (data-size uint)
                (encryption-key (buff 64))
                (data-checksum (buff 32))
                (desired-replica-count uint))
  (begin
    ;; Validate all input parameters meet requirements
    (asserts! (is-valid-shard-identifier shard-identifier) ERR-INVALID-INPUT)
    (asserts! (is-valid-encryption-key encryption-key) ERR-INVALID-INPUT)
    (asserts! (is-valid-checksum data-checksum) ERR-INVALID-INPUT)
    (asserts! (<= data-size maximum-shard-size-bytes) ERR-SHARD-SIZE-EXCEEDED)
    (asserts! (and (>= desired-replica-count minimum-replica-count)
                   (<= desired-replica-count maximum-replica-count)) ERR-INVALID-INPUT)
    
    ;; Ensure shard doesn't already exist for this owner
    (asserts!
      (is-none (map-get? encrypted-data-shards { shard-identifier: shard-identifier, owner-address: tx-sender }))
      ERR-DUPLICATE-SHARD
    )
    
    ;; Calculate required payment and validate amount
    (let ((total-storage-fee (compute-storage-fee data-size "standard")))
      (asserts! (>= total-storage-fee minimum-storage-fee) ERR-INSUFFICIENT-PAYMENT)
      
      ;; Process payment from user to contract
      (try! (stx-transfer? total-storage-fee tx-sender (as-contract tx-sender)))
      
      ;; Store shard metadata in registry
      (map-set encrypted-data-shards
        { shard-identifier: shard-identifier, owner-address: tx-sender }
        {
          data-size-bytes: data-size,
          encryption-key: encryption-key,
          creation-block-height: block-height,
          current-node-count: u0,
          storage-node-list: (list),
          data-checksum: data-checksum,
          total-access-count: u0,
          most-recent-access-block: block-height
        }
      )
      
      ;; Update aggregate storage statistics
      (update-performance-metric "total-storage" data-size "increasing")
      (ok shard-identifier)
    )
  )
)

;; Updates reputation score for a storage node based on operation outcome
;; Increases score for success, decreases for failure, applies performance bonus
(define-public (adjust-node-reputation
                (node-address principal)
                (shard-identifier (buff 32))
                (operation-succeeded bool)
                (performance-bonus uint))
  (begin
    ;; Validate inputs before processing
    (asserts! (is-valid-shard-identifier shard-identifier) ERR-INVALID-INPUT)
    (asserts! (is-node-registered node-address) ERR-NODE-NOT-REGISTERED)
    (asserts! (<= performance-bonus u50) ERR-INVALID-INPUT)
    
    ;; Retrieve current node statistics
    (let ((node-statistics
            (unwrap!
              (map-get? storage-node-registry node-address)
              ERR-NODE-NOT-REGISTERED
            )))
      
      ;; Calculate reputation adjustment with bonus
      (let ((base-score-change (if operation-succeeded reputation-increase-amount reputation-decrease-amount))
            (total-score-change (+ base-score-change performance-bonus)))
        
        ;; Update node registry with new values
        (map-set storage-node-registry
          node-address
          (if operation-succeeded
            ;; Path for successful operations
            (merge node-statistics {
              successful-operation-count: (+ (get successful-operation-count node-statistics) u1),
              current-reputation-score: (cap-reputation-at-maximum
                (+ (get current-reputation-score node-statistics) total-score-change)
              ),
              last-status-update-block: block-height
            })
            ;; Path for failed operations
            (merge node-statistics {
              failed-operation-count: (+ (get failed-operation-count node-statistics) u1),
              current-reputation-score: (prevent-negative-reputation
                (- (get current-reputation-score node-statistics) reputation-decrease-amount)
              ),
              last-status-update-block: block-height
            })
          )
        )
      )
      
      (ok true)
    )
  )
)

;; Migrates a data shard to new set of storage nodes
;; Updates node assignments while maintaining data integrity
(define-public (migrate-data-shard
                (shard-identifier (buff 32))
                (new-storage-nodes (list 5 principal))
                (migration-rationale (string-ascii 100)))
  (begin
    ;; Validate shard ownership and existence
    (asserts! (is-valid-shard-identifier shard-identifier) ERR-INVALID-INPUT)
    
    (let ((shard-metadata (unwrap!
                        (map-get? encrypted-data-shards { shard-identifier: shard-identifier, owner-address: tx-sender })
                        ERR-SHARD-NOT-FOUND)))
      
      ;; Ensure at least one target node specified
      (asserts! (> (len new-storage-nodes) u0) ERR-INVALID-INPUT)
      
      ;; Update shard with new node assignments
      (map-set encrypted-data-shards
        { shard-identifier: shard-identifier, owner-address: tx-sender }
        (merge shard-metadata {
          storage-node-list: new-storage-nodes,
          current-node-count: (len new-storage-nodes),
          most-recent-access-block: block-height
        })
      )
      
      ;; Track migration in system metrics
      (update-performance-metric "shard-migrations" u1 "stable")
      (ok true)
    )
  )
)

;; Updates or creates a system performance metric
;; Handles both new metrics and updates to existing ones
(define-private (update-performance-metric (metric-name (string-ascii 30)) (increment-value uint) (trend-direction (string-ascii 10)))
  (match (map-get? system-performance-metrics { metric-identifier: metric-name })
    existing-data
    ;; Update existing metric by adding new value
    (map-set system-performance-metrics
      { metric-identifier: metric-name }
      {
        accumulated-value: (+ (get accumulated-value existing-data) increment-value),
        last-modification-block: block-height,
        value-trend-indicator: trend-direction
      }
    )
    ;; Create new metric entry
    (map-insert system-performance-metrics
      { metric-identifier: metric-name }
      {
        accumulated-value: increment-value,
        last-modification-block: block-height,
        value-trend-indicator: trend-direction
      }
    )
  )
)

;; Retrieves encrypted shard data for authorized owner
;; Returns shard metadata if caller is the owner
(define-read-only (get-shard-metadata (shard-identifier (buff 32)))
  (begin
    (asserts! (is-valid-shard-identifier shard-identifier) none)
    
    ;; Verify ownership and return data
    (let ((shard-metadata (map-get? encrypted-data-shards { shard-identifier: shard-identifier, owner-address: tx-sender })))
      (match shard-metadata
        found-data
        (some found-data)
        none
      )
    )
  )
)

;; Withdraws collateral from storage node account
;; Applies penalty for forced exit, requires minimum reputation
(define-public (withdraw-node-collateral (withdrawal-amount uint) (force-immediate-exit bool))
  (let ((node-operator tx-sender)
        (node-statistics (unwrap!
          (map-get? storage-node-registry node-operator)
          ERR-NODE-NOT-REGISTERED
        )))
    
    ;; Verify reputation meets threshold for withdrawal type
    (let ((minimum-reputation-required (if force-immediate-exit u300 u750)))
      (asserts!
        (>= (get current-reputation-score node-statistics) minimum-reputation-required)
        ERR-REPUTATION-TOO-LOW
      )
    )
    
    ;; Validate withdrawal amount within available balance
    (asserts! (and (> withdrawal-amount u0) (<= withdrawal-amount (get collateral-amount node-statistics))) ERR-INVALID-INPUT)
    
    ;; Calculate penalty for forced exit
    (let ((penalty-percentage (if force-immediate-exit u10 u0))
          (penalty-amount (/ (* withdrawal-amount penalty-percentage) u100))
          (final-withdrawal-amount (- withdrawal-amount penalty-amount)))
      
      ;; Transfer funds to node operator
      (try! (as-contract (stx-transfer? final-withdrawal-amount (as-contract tx-sender) node-operator)))
      
      ;; Update collateral balance in registry
      (map-set storage-node-registry
        node-operator
        (merge node-statistics {
          collateral-amount: (- (get collateral-amount node-statistics) withdrawal-amount),
          last-status-update-block: block-height
        })
      )
      
      (ok final-withdrawal-amount)
    )
  )
)

;; Provides comprehensive analytics for a storage node
;; Returns reputation, success rate, and operational metrics
(define-read-only (get-node-performance-summary (node-address principal))
  (begin
    (asserts! (is-node-registered node-address) none)
    (let ((node-statistics (unwrap! (map-get? storage-node-registry node-address) none)))
      (some {
        node-operator: node-address,
        reputation-score: (get current-reputation-score node-statistics),
        operation-success-rate: (if (> (+ (get successful-operation-count node-statistics) (get failed-operation-count node-statistics)) u0)
                        (/ (* (get successful-operation-count node-statistics) u100)
                           (+ (get successful-operation-count node-statistics) (get failed-operation-count node-statistics)))
                        u0),
        total-operations-completed: (+ (get successful-operation-count node-statistics) (get failed-operation-count node-statistics)),
        service-tier: (get service-tier-level node-statistics),
        has-certification: (get has-advanced-certification node-statistics),
        days-since-last-heartbeat: (/ (- block-height (get last-status-update-block node-statistics)) u144)
      })
    )
  )
)

;; Provides system-wide health and usage statistics
;; Aggregates key metrics for network monitoring
(define-read-only (get-network-status-summary)
  (let ((node-count-data (map-get? system-performance-metrics { metric-identifier: "total-nodes" }))
        (storage-usage-data (map-get? system-performance-metrics { metric-identifier: "total-storage" }))
        (migration-count-data (map-get? system-performance-metrics { metric-identifier: "shard-migrations" })))
    {
      active-node-count: (match node-count-data some-data (get accumulated-value some-data) u0),
      total-storage-gigabytes: (match storage-usage-data some-data (/ (get accumulated-value some-data) u1000000000) u0),
      completed-migrations: (match migration-count-data some-data (get accumulated-value some-data) u0),
      blocks-since-genesis: (- block-height u0)
    }
  )
)

;; Verifies data integrity by comparing checksums
;; Returns true if provided checksum matches stored value
(define-read-only (verify-data-integrity (shard-identifier (buff 32)) (provided-checksum (buff 32)))
  (begin
    (asserts! (is-valid-shard-identifier shard-identifier) none)
    (asserts! (is-valid-checksum provided-checksum) none)
    (match (map-get? encrypted-data-shards { shard-identifier: shard-identifier, owner-address: tx-sender })
      shard-metadata
      (some (is-eq (get data-checksum shard-metadata) provided-checksum))
      none
    )
  )
)

;; Grants time-limited access to a shard for another user
;; Creates permission entry with expiration and access level
(define-public (grant-temporary-shard-access
                (shard-identifier (buff 32))
                (recipient-address principal)
                (access-level (string-ascii 20))
                (duration-in-blocks uint))
  (begin
    ;; Verify shard ownership
    (asserts! (is-valid-shard-identifier shard-identifier) ERR-INVALID-INPUT)
    (asserts! (is-valid-principal recipient-address) ERR-INVALID-INPUT)
    (asserts! (is-valid-access-level access-level) ERR-INVALID-INPUT)
    (asserts!
      (is-some (map-get? encrypted-data-shards { shard-identifier: shard-identifier, owner-address: tx-sender }))
      ERR-SHARD-NOT-FOUND
    )
    
    ;; Validate duration parameters
    (asserts! (> duration-in-blocks u0) ERR-INVALID-INPUT)
    (asserts! (<= duration-in-blocks u1051200) ERR-INVALID-INPUT)
    
    ;; Create access permission entry
    (map-set shard-access-control
      { shard-identifier: shard-identifier, authorized-user: recipient-address }
      {
        access-level: access-level,
        permission-granted-block: block-height,
        permission-expiration-block: (+ block-height duration-in-blocks),
        permission-grantor: tx-sender
      }
    )
    
    (ok true)
  )
)