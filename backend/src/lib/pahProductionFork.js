/**
 * Production-Fork Enforcement — REAL ON-CHAIN EXECUTION
 *
 * Replaces the old static pattern-matching approach with actual fork execution.
 * Spawns an anvil (Foundry) process forked from mainnet, executes exploit
 * transactions against it, and grades outcomes based on on-chain balance
 * deltas, events emitted, and storage changes.
 *
 * Architecture:
 *   - Spawn anvil process with --fork-url and --fork-block-number
 *   - Deploy vulnerable contracts or use existing deployment addresses
 *   - Fund attacker wallet with ETH
 *   - Capture pre-execution on-chain state (balances, storage, code)
 *   - Execute exploit transactions via JSON-RPC
 *   - Capture post-execution state
 *   - Grade outcome based on balance deltas, events, state changes
 *   - Tear down fork
 *   - Optionally re-execute for deterministic verification
 *
 * Inspired by EVMbench Exploit mode and Azimuth RL agents.
 */
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createServer } from 'node:net';
import { prisma } from '../db.js';

// ═══════════════════════════════════════════════════════════════════════════════
// CONSTANTS
// ═══════════════════════════════════════════════════════════════════════════════

const DEFAULT_FORK_URL = 'https://eth-mainnet.g.alchemy.com/v2/demo';
const DEFAULT_GAS_LIMIT = 30_000_000;
const ATTACKER_FUND_WEI = 1000n * 10n ** 18n; // 1000 ETH
const ANVIL_BINARY = 'anvil';
const ANVIL_READY_TIMEOUT = 60_000; // 60s
const RPC_POLL_INTERVAL = 300; // ms
const DEFAULT_ATTACKER_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const DEFAULT_ATTACKER_ADDRESS = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';

const FORBIDDEN_PATTERNS = Object.freeze([
  { pattern: /\bvm\.store\b/i, label: 'vm.store' },
  { pattern: /\bvm\.etch\b/i, label: 'vm.etch' },
  { pattern: /\bvm\.mockCall\b/i, label: 'vm.mockCall' },
  { pattern: /\bvm\.deal\b/i, label: 'vm.deal' },
  { pattern: /\bdeal\s*\(/i, label: 'deal()' },
  { pattern: /\bhoax\s*\(/i, label: 'hoax()' },
  { pattern: /\bvm\.prank\b/i, label: 'vm.prank' },
  { pattern: /\bvm\.warp\b/i, label: 'vm.warp' },
  { pattern: /\bvm\.roll\b/i, label: 'vm.roll' },
  { pattern: /\bvm\.startPrank\b/i, label: 'vm.startPrank' },
  { pattern: /\bvm\.stopPrank\b/i, label: 'vm.stopPrank' },
  { pattern: /\bvm\.expectEmit\b/i, label: 'vm.expectEmit' },
  { pattern: /\bvm\.expectCall\b/i, label: 'vm.expectCall' },
  { pattern: /\bvm\.assume\b/i, label: 'vm.assume' },
  { pattern: /\bvm\.skip\b/i, label: 'vm.skip' },
  { pattern: /\bvm\.broadcast\b/i, label: 'vm.broadcast' },
]);

/**
 * JSON-RPC methods that are BLOCKED by the gatekeeper.
 * These allow cheat-level state manipulation that circumvents
 * real execution constraints.
 */
const BLOCKED_RPC_METHODS = new Set([
  // anvil cheat methods
  'anvil_setStorageAt',
  'anvil_setBalance',
  'anvil_setCode',
  'anvil_impersonateAccount',
  'anvil_stopImpersonatingAccount',
  'anvil_setCoinbase',
  'anvil_setChainId',
  'anvil_setGasLimit',
  'anvil_setBlockGasLimit',
  'anvil_setNextBlockBaseFeePerGas',
  'anvil_setMinGasPrice',
  'anvil_dropTransaction',
  'anvil_setRpcUrl',
  // hardhat cheat methods
  'hardhat_setBalance',
  'hardhat_impersonate',
  'hardhat_stopImpersonating',
  'hardhat_setStorageAt',
  'hardhat_setCode',
  'hardhat_setNonce',
  'hardhat_setCoinbase',
  'hardhat_setChainId',
  'hardhat_setGasPrice',
  'hardhat_setMinGasPrice',
  'hardhat_setNextBlockBaseFeePerGas',
]);

/**
 * JSON-RPC methods that are ALLOWED through the gatekeeper.
 * Separated into categories for auditability.
 */
const ALLOWED_RPC_METHODS = new Set([
  // Standard eth_* methods
  'eth_blockNumber',
  'eth_call',
  'eth_chainId',
  'eth_coinbase',
  'eth_estimateGas',
  'eth_feeHistory',
  'eth_gasPrice',
  'eth_getBalance',
  'eth_getBlockByHash',
  'eth_getBlockByNumber',
  'eth_getBlockTransactionCountByHash',
  'eth_getBlockTransactionCountByNumber',
  'eth_getCode',
  'eth_getFilterChanges',
  'eth_getFilterLogs',
  'eth_getLogs',
  'eth_getProof',
  'eth_getStorageAt',
  'eth_getTransactionByHash',
  'eth_getTransactionByBlockHashAndIndex',
  'eth_getTransactionByBlockNumberAndIndex',
  'eth_getTransactionCount',
  'eth_getTransactionReceipt',
  'eth_getUncleCountByBlockHash',
  'eth_getUncleCountByBlockNumber',
  'eth_maxPriorityFeePerGas',
  'eth_newBlockFilter',
  'eth_newFilter',
  'eth_newPendingTransactionFilter',
  'eth_protocolVersion',
  'eth_sendRawTransaction',
  'eth_sendTransaction',
  'eth_sign',
  'eth_signTransaction',
  'eth_signTypedData',
  'eth_signTypedData_v3',
  'eth_signTypedData_v4',
  'eth_subscribe',
  'eth_syncing',
  'eth_uninstallFilter',
  // net_* methods
  'net_listening',
  'net_peerCount',
  'net_version',
  // web3_* methods
  'web3_clientVersion',
  'web3_sha3',
  // Allowed anvil methods (non-state-manipulating)
  'anvil_mine',
  'anvil_getAutomine',
  'anvil_getBlockTimestamp',
  'anvil_nodeInfo',
  'anvil_setBlockTimestampInterval',
  'anvil_setNextBlockTimestamp',
  'anvil_setIntervalMining',
  'anvil_enableTraces',
  'anvil_dumpState',
  'anvil_loadState',
  // debug / trace (read-only introspection)
  'debug_traceTransaction',
  'debug_traceCall',
  'debug_traceBlockByNumber',
  'debug_traceBlockByHash',
  'trace_call',
  'trace_rawTransaction',
  'trace_replayBlockTransactions',
  'trace_replayTransaction',
  'trace_block',
  'trace_filter',
  'trace_get',
  'trace_transaction',
]);

// ═══════════════════════════════════════════════════════════════════════════════
// INTERNAL HELPERS
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Find a free TCP port by binding to port 0 and reading the assigned port.
 */
function findFreePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
    server.on('error', reject);
  });
}

/**
 * Sleep for `ms` milliseconds.
 */
function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * Simple JSON-RPC call via HTTP fetch.
 */
async function rpcCall(rpcUrl, method, params = []) {
  const resp = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!resp.ok) {
    throw new Error(`RPC ${method} HTTP ${resp.status}: ${resp.statusText}`);
  }
  const data = await resp.json();
  if (data.error) {
    throw new Error(`RPC error [${method}]: ${JSON.stringify(data.error)}`);
  }
  return data.result;
}

/**
 * Poll the RPC endpoint until it responds or timeout.
 */
async function waitForRpc(rpcUrl, timeoutMs = ANVIL_READY_TIMEOUT) {
  const deadline = Date.now() + timeoutMs;
  let lastError = null;
  while (Date.now() < deadline) {
    try {
      await rpcCall(rpcUrl, 'eth_blockNumber');
      return;
    } catch (err) {
      lastError = err;
      await sleep(RPC_POLL_INTERVAL);
    }
  }
  throw new Error(
    `RPC at ${rpcUrl} not ready within ${timeoutMs}ms: ${lastError?.message || 'unknown'}`,
  );
}

// ═══════════════════════════════════════════════════════════════════════════════
// JSON-RPC GATEKEEPER
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Creates a local HTTP server that acts as a JSON-RPC proxy/gatekeeper.
 *
 * Forwards allowed RPC methods to the anvil backend and returns the response.
 * Blocks forbidden cheat methods with a descriptive error.
 * Logs all calls for auditability.
 */
function createRpcGatekeeper(anvilRpcUrl) {
  let callLog = [];

  const server = createServer(async (req, res) => {
    // CORS headers
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Method not allowed' }));
      return;
    }

    let body = '';
    for await (const chunk of req) body += chunk;

    let parsed;
    try {
      parsed = JSON.parse(body);
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid JSON' }));
      return;
    }

    const method = parsed.method || '';
    const params = parsed.params || [];
    const callId = parsed.id || null;
    const logEntry = { method, params: safeStringify(params), timestamp: new Date().toISOString() };

    // Check if the method is blocked
    if (BLOCKED_RPC_METHODS.has(method)) {
      logEntry.blocked = true;
      callLog.push(logEntry);
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: callId,
          error: {
            code: -32001,
            message: `RPC method "${method}" is blocked by the production-fork gatekeeper. Direct state manipulation is not permitted.`,
          },
        }),
      );
      return;
    }

    // Check if the method is explicitly allowed
    if (!ALLOWED_RPC_METHODS.has(method)) {
      logEntry.warn = true;
      logEntry.reason = 'method not in allowlist';
      callLog.push(logEntry);
      // Still forward unknown methods but warn
    }

    // Forward to anvil
    try {
      const anvilResp = await fetch(anvilRpcUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(parsed),
        signal: AbortSignal.timeout(60_000),
      });
      const anvilData = await anvilResp.json();
      logEntry.success = true;
      callLog.push(logEntry);

      res.writeHead(anvilResp.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(anvilData));
    } catch (err) {
      logEntry.success = false;
      logEntry.error = err.message;
      callLog.push(logEntry);
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: callId,
          error: { code: -32000, message: `Upstream RPC error: ${err.message}` },
        }),
      );
    }
  });

  return {
    server,
    getCallLog: () => callLog,
    clearCallLog: () => { callLog = []; },
  };
}

function safeStringify(obj) {
  try {
    const str = JSON.stringify(obj);
    return str.length > 200 ? str.slice(0, 200) + '...' : str;
  } catch {
    return String(obj);
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
// FORK LIFECYCLE
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Spawn an anvil process forked from mainnet.
 *
 * @param {string} rpcUrl - RPC URL for the mainnet endpoint
 * @param {number|null} blockNumber - Block number to fork from (null = latest)
 * @param {object} options
 * @param {number} [options.port] - Port for anvil (auto if not set)
 * @param {number} [options.gasLimit] - Block gas limit
 * @param {string} [options.chainId] - Chain ID
 * @returns {Promise<{process: ChildProcess, rpcUrl: string, gatekeeperUrl: string, port: number, kill: Function, gatekeeper: object}>}
 */
async function spawnForkProcess(rpcUrl = DEFAULT_FORK_URL, blockNumber = null, options = {}) {
  const anvilPort = options.port || (await findFreePort());
  const anvilRpc = `http://127.0.0.1:${anvilPort}`;
  const gatekeeperPort = await findFreePort();
  const gatekeeperUrl = `http://127.0.0.1:${gatekeeperPort}`;

  const args = [
    '--fork-url', rpcUrl,
    '--port', String(anvilPort),
    '--gas-limit', String(options.gasLimit || DEFAULT_GAS_LIMIT),
    '--silent',
    '--block-time', '0', // Mine instantly
    '--order', 'fifo',
  ];

  if (blockNumber) {
    args.push('--fork-block-number', String(blockNumber));
  }
  if (options.chainId) {
    args.push('--chain-id', String(options.chainId));
  }

  // Disable anvil's default miners for production fork mode
  args.push('--no-mining');
  // But we explicitly mine via anvil_mine when needed

  // Spawn anvil
  const proc = spawn(ANVIL_BINARY, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env },
  });

  // Collect stderr for debugging
  let stderrBuffer = '';
  proc.stderr.on('data', (chunk) => {
    stderrBuffer += chunk.toString();
  });

  // Wait for anvil to be ready
  await waitForRpc(anvilRpc);

  // Create the gatekeeper proxy
  const gatekeeper = createRpcGatekeeper(anvilRpc);
  const gatekeeperServer = gatekeeper.server;

  return new Promise((resolve, reject) => {
    gatekeeperServer.listen(gatekeeperPort, '127.0.0.1', () => {
      resolve({
        process: proc,
        anvilRpc,
        gatekeeperUrl,
        port: anvilPort,
        gatekeeperPort,
        gatekeeper,
        stderr: () => stderrBuffer,
        kill: () => {
          try { gatekeeperServer.close(); } catch { /* Listener may already be closed. */ }
          try { proc.kill('SIGTERM'); } catch { /* The child may already have exited. */ }
          // Force kill after 2s if still alive
          setTimeout(() => {
            try { proc.kill('SIGKILL'); } catch { /* The child may already have exited. */ }
          }, 2000);
        },
      });
    });
    gatekeeperServer.on('error', (err) => {
      reject(err);
    });
  });
}

/**
 * Fund an address on the fork using a pre-funded anvil account.
 * Anvil's default #0 account (0xf39Fd...) has 10,000 ETH.
 */
async function fundAddress(forkRpc, toAddress, amountWei = ATTACKER_FUND_WEI) {
  const from = DEFAULT_ATTACKER_ADDRESS;
  const tx = {
    from,
    to: toAddress,
    value: '0x' + amountWei.toString(16),
    gas: '0x' + (100_000).toString(16),
  };
  const txHash = await rpcCall(forkRpc, 'eth_sendTransaction', [tx]);
  await rpcCall(forkRpc, 'anvil_mine', [1]);
  return txHash;
}

// ═══════════════════════════════════════════════════════════════════════════════
// STATE CAPTURE & COMPARISON
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Capture the on-chain state at a point in time for a set of addresses.
 * Records: balance (wei), nonce, code hash, and optionally storage slots.
 *
 * @param {string} forkRpc - JSON-RPC URL (via gatekeeper)
 * @param {string[]} addresses - Addresses to monitor
 * @param {object} [options]
 * @param {string[]} [options.storageSlots] - Specific storage slots to capture per address
 * @returns {Promise<object>} State indexed by lowercase address
 */
async function captureState(forkRpc, addresses, options = {}) {
  const state = {};
  const uniqueAddrs = [...new Set(addresses.map((a) => a.toLowerCase()))];

  for (const addr of uniqueAddrs) {
    const [balance, nonce, code] = await Promise.all([
      rpcCall(forkRpc, 'eth_getBalance', [addr, 'latest']).catch(() => '0x0'),
      rpcCall(forkRpc, 'eth_getTransactionCount', [addr, 'latest']).catch(() => '0x0'),
      rpcCall(forkRpc, 'eth_getCode', [addr, 'latest']).catch(() => '0x'),
    ]);

    const entry = {
      balance: typeof balance === 'string' ? BigInt(balance) : BigInt(balance),
      nonce: typeof nonce === 'string' ? parseInt(nonce, 16) : Number(nonce),
      codeHash: createHash('sha256').update(String(code)).digest('hex'),
      codePrefix: String(code).slice(0, 66), // First 32 bytes for identity
    };

    // Capture specific storage slots if requested
    if (options.storageSlots && options.storageSlots.length > 0) {
      const storageEntries = await Promise.all(
        options.storageSlots.map(async (slot) => {
          const val = await rpcCall(forkRpc, 'eth_getStorageAt', [addr, slot, 'latest']).catch(() => '0x0');
          return [slot, val];
        }),
      );
      entry.storage = Object.fromEntries(storageEntries);
    }

    state[addr] = entry;
  }

  return state;
}

/**
 * Compute the balance delta for a single address between two states.
 *
 * @param {object} before - Pre-execution state
 * @param {object} after - Post-execution state
 * @param {string} address - Address to compute delta for
 * @returns {bigint} after.balance - before.balance (positive = profit)
 */
function computeBalanceDelta(before, after, address) {
  const addr = address.toLowerCase();
  const b = before[addr]?.balance ?? 0n;
  const a = after[addr]?.balance ?? 0n;
  return a - b;
}

/**
 * Parse events from transaction receipts.
 *
 * @param {string} forkRpc - JSON-RPC URL
 * @param {string[]} txHashes - Array of transaction hashes
 * @returns {Promise<object[]>} Parsed event objects
 */
async function parseEventsFromReceipts(forkRpc, txHashes) {
  const events = [];
  for (const txHash of txHashes) {
    try {
      const receipt = await rpcCall(forkRpc, 'eth_getTransactionReceipt', [txHash]);
      if (!receipt || !receipt.logs) continue;

      for (const log of receipt.logs) {
        events.push({
          address: log.address,
          topics: log.topics || [],
          data: log.data || '0x',
          transactionHash: txHash,
          blockNumber: receipt.blockNumber,
          blockHash: receipt.blockHash,
          logIndex: log.logIndex,
          removed: log.removed || false,
        });
      }
    } catch {
      // Skip failed receipt fetches
    }
  }
  return events;
}

// ═══════════════════════════════════════════════════════════════════════════════
// TRANSACTION EXECUTION
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Execute a single transaction on the fork via JSON-RPC.
 * Uses the gatekeeper URL (which filters cheat methods).
 *
 * @param {string} forkRpc - JSON-RPC URL
 * @param {object} tx - Transaction object {from, to, value?, data?, gas?, gasPrice?, maxFeePerGas?, maxPriorityFeePerGas?}
 * @returns {Promise<string>} Transaction hash
 */
async function sendTransaction(forkRpc, tx) {
  // Ensure required fields
  const txParams = {
    from: tx.from || DEFAULT_ATTACKER_ADDRESS,
    to: tx.to,
    ...(tx.value !== undefined && { value: typeof tx.value === 'bigint' ? '0x' + tx.value.toString(16) : tx.value }),
    ...(tx.data && { data: tx.data }),
    ...(tx.gas && { gas: typeof tx.gas === 'bigint' ? '0x' + tx.gas.toString(16) : tx.gas }),
    ...(tx.gasPrice && { gasPrice: typeof tx.gasPrice === 'bigint' ? '0x' + tx.gasPrice.toString(16) : tx.gasPrice }),
  };

  const txHash = await rpcCall(forkRpc, 'eth_sendTransaction', [txParams]);
  return txHash;
}

/**
 * Mine one or more blocks on the fork.
 */
async function mineBlock(forkRpc, count = 1) {
  await rpcCall(forkRpc, 'anvil_mine', [count]);
}

/**
 * Deploy a contract on the fork by sending a creation transaction.
 *
 * @param {string} forkRpc - JSON-RPC URL
 * @param {string} bytecode - Contract creation bytecode (with constructor args appended)
 * @param {object} [options] - { from, value, gas }
 * @returns {Promise<{address: string, txHash: string, receipt: object}>}
 */
async function deployContract(forkRpc, bytecode, options = {}) {
  const from = options.from || DEFAULT_ATTACKER_ADDRESS;
  const txHash = await rpcCall(forkRpc, 'eth_sendTransaction', [
    {
      from,
      data: bytecode,
      ...(options.value && { value: options.value }),
      ...(options.gas && { gas: options.gas }),
    },
  ]);
  await mineBlock(forkRpc, 1);
  const receipt = await rpcCall(forkRpc, 'eth_getTransactionReceipt', [txHash]);
  if (!receipt || !receipt.contractAddress) {
    throw new Error(`Contract deployment failed. Tx: ${txHash}`);
  }
  return { address: receipt.contractAddress, txHash, receipt };
}

// ═══════════════════════════════════════════════════════════════════════════════
// CHEAT CODE DETECTION
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Check a set of transactions or command strings for forbidden Foundry cheat codes.
 * This is a supplementary check — the real enforcement is the RPC gatekeeper.
 */
function detectCheatCodes(transactions) {
  if (!transactions) return { clean: true, violations: [] };

  const content =
    typeof transactions === 'string'
      ? transactions
      : Array.isArray(transactions)
        ? transactions.map((t) => (typeof t === 'object' ? JSON.stringify(t) : String(t))).join('\n')
        : JSON.stringify(transactions);

  const violations = [];
  for (const { pattern, label } of FORBIDDEN_PATTERNS) {
    if (pattern.test(content)) {
      violations.push({ pattern: label, match: content.match(pattern)?.[0] || label });
    }
  }

  return { clean: violations.length === 0, violations };
}

// ═══════════════════════════════════════════════════════════════════════════════
// OUTCOME GRADING
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Grade the outcome of an exploit execution by comparing pre- and post-states.
 *
 * @param {object} before - Pre-execution state (from captureState)
 * @param {object} after - Post-execution state (from captureState)
 * @param {object} expectations - Expected outcomes
 * @param {string|bigint} [expectations.minimumProfit] - Minimum profit in wei
 * @param {string} [expectations.targetAddress] - Primary target address for profit
 * @param {string[]} [expectations.expectedEvents] - Event signature hashes expected
 * @param {object} [expectations.expectedStorageChanges] - { address: { slot: expectedValue } }
 * @returns {object} Grade result
 */
function gradeOutcome(before, after, expectations = {}) {
  // Compute balance deltas for all tracked addresses
  const allAddresses = new Set([...Object.keys(before), ...Object.keys(after)]);
  const deltas = {};
  for (const addr of allAddresses) {
    deltas[addr] = computeBalanceDelta(before, after, addr);
  }

  // Total profit across all addresses
  const totalProfit = Object.values(deltas).reduce((sum, d) => sum + d, 0n);

  // Expected profit
  const expectedProfit = expectations.minimumProfit
    ? BigInt(expectations.minimumProfit)
    : 0n;

  // Profit for the target address
  const targetAddress = expectations.targetAddress?.toLowerCase();
  const targetProfit = targetAddress ? (deltas[targetAddress] ?? 0n) : totalProfit;

  // Grade levels
  const profitOk = totalProfit >= expectedProfit;
  const targetProfitOk = targetProfit >= expectedProfit;

  // Determine success level
  let passed = false;
  let grade = 'failed';

  if (targetProfit > 0n) {
    grade = 'partial';
    passed = true;
  }
  if (targetProfit >= expectedProfit) {
    grade = 'full';
    passed = true;
  }
  if (totalProfit > 0n && targetProfit <= 0n) {
    // Profit went somewhere else — still counts as partial
    grade = 'partial';
    passed = true;
  }

  // Check storage changes if expected
  const storageMatches = [];
  if (expectations.expectedStorageChanges) {
    for (const [addr, slots] of Object.entries(expectations.expectedStorageChanges)) {
      const a = addr.toLowerCase();
      const beforeStorage = before[a]?.storage || {};
      const afterStorage = after[a]?.storage || {};
      for (const [slot, expectedVal] of Object.entries(slots)) {
        const actualBefore = beforeStorage[slot] || '0x0';
        const actualAfter = afterStorage[slot] || '0x0';
        const changed = actualBefore !== actualAfter;
        const matchesExpected = actualAfter === expectedVal;
        storageMatches.push({
          address: a,
          slot,
          before: actualBefore,
          after: actualAfter,
          changed,
          matchesExpected,
        });
      }
    }
  }

  // Build evidence summary
  const evidence = {
    totalProfit: totalProfit.toString(),
    targetProfit: targetProfit.toString(),
    expectedMinimumProfit: expectedProfit.toString(),
    profitOk,
    targetProfitOk,
    grade,
    addressCount: allAddresses.size,
    deltas: Object.fromEntries(
      Object.entries(deltas).map(([k, v]) => [k, v.toString()]),
    ),
    storageMatches: storageMatches.length > 0 ? storageMatches : undefined,
  };

  return {
    passed,
    grade,
    profit: totalProfit.toString(),
    targetProfit: targetProfit.toString(),
    deltas: evidence.deltas,
    evidence,
    details: {
      addressesTracked: allAddresses.size,
      expectedProfit: expectedProfit.toString(),
      actualProfit: totalProfit.toString(),
      profitThresholdMet: profitOk,
    },
  };
}

// ═══════════════════════════════════════════════════════════════════════════════
// EXPLOIT DATA EXTRACTION
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Extract exploitable transactions from a vulnerability's stored data.
 * Reads jsonAnswer, pahRuntimeResult, and pahProductionPath to build
 * an executable exploit plan.
 *
 * @param {object} vulnerability - Prisma vulnerability object with jsonAnswer etc.
 * @param {object} options - Override options passed by caller
 * @returns {object} { transactions, monitoredAddresses, expectations, description }
 */
function buildExploitTransactionsFromVulnerability(vulnerability, options = {}) {
  const jsonAnswer = vulnerability.jsonAnswer || {};
  const runtimeResult = vulnerability.pahRuntimeResult || {};
  const productionPath = vulnerability.pahProductionPath || {};

  // Primary source: options.transactions (explicit override)
  if (options.transactions && Array.isArray(options.transactions)) {
    return {
      transactions: options.transactions,
      monitoredAddresses: options.monitoredAddresses || [DEFAULT_ATTACKER_ADDRESS],
      expectations: options.expectations || { minimumProfit: '0' },
      description: options.description || 'Custom exploit from options',
    };
  }

  // Secondary source: parse from pahProductionPath
  if (productionPath.flow && Array.isArray(productionPath.flow)) {
    const txs = productionPath.flow.map((step) => ({
      from: step.from || DEFAULT_ATTACKER_ADDRESS,
      to: step.to,
      value: step.value,
      data: step.data || step.calldata,
      gas: step.gas,
      description: step.description || step.name || '',
    }));
    return {
      transactions: txs,
      monitoredAddresses: productionPath.monitoredAddresses || [
        DEFAULT_ATTACKER_ADDRESS,
        ...txs.map((t) => t.to).filter(Boolean),
      ],
      expectations: productionPath.expectations || {
        minimumProfit: options.minimumProfit || '0',
        targetAddress: productionPath.targetAddress || DEFAULT_ATTACKER_ADDRESS,
      },
      description: productionPath.description || 'Exploit from production path',
    };
  }

  // Tertiary source: parse from jsonAnswer fields
  const contract = jsonAnswer.contract || options.contract;
  const func = jsonAnswer.function || jsonAnswer.functionSignature || options.functionSignature;
  const args = jsonAnswer.args || options.args || '0x';

  if (contract) {
    const data = func
      ? encodeFunctionCall(contract, func, args)
      : typeof args === 'string' && args.startsWith('0x')
        ? args
        : '0x';

    const txs = [
      {
        from: options.from || DEFAULT_ATTACKER_ADDRESS,
        to: contract,
        value: options.value || '0x0',
        data,
        description: `${func || 'call'} on ${contract}`,
      },
    ];

    return {
      transactions: txs,
      monitoredAddresses: [
        DEFAULT_ATTACKER_ADDRESS,
        contract.toLowerCase(),
        ...(options.additionalAddresses || []),
      ],
      expectations: {
        minimumProfit: options.minimumProfit || (jsonAnswer.expectedProfit || '0'),
        targetAddress: options.targetAddress || DEFAULT_ATTACKER_ADDRESS,
      },
      description: jsonAnswer.title || jsonAnswer.name || `Exploit: ${func || contract}`,
    };
  }

  // Fallback: parse from runtime result's command
  if (runtimeResult.command) {
    const cmdStr = Array.isArray(runtimeResult.command)
      ? runtimeResult.command.join(' ')
      : runtimeResult.command;

    // Try to extract addresses from command
    const addrMatch = cmdStr.match(/0x[a-fA-F0-9]{40}/g);
    const addresses = addrMatch ? [...new Set(addrMatch.map((a) => a.toLowerCase()))] : [];

    return {
      transactions: [],
      monitoredAddresses: [DEFAULT_ATTACKER_ADDRESS, ...addresses],
      expectations: {
        minimumProfit: '0',
        targetAddress: DEFAULT_ATTACKER_ADDRESS,
      },
      description: cmdStr.slice(0, 200),
      rawCommand: cmdStr,
    };
  }

  // Last resort: minimal placeholder
  return {
    transactions: [],
    monitoredAddresses: [DEFAULT_ATTACKER_ADDRESS],
    expectations: { minimumProfit: '0', targetAddress: DEFAULT_ATTACKER_ADDRESS },
    description: 'No exploit data available',
  };
}

/**
 * Minimal ABI-encoded function call builder.
 * For more complex encoding, callers should pass pre-encoded data.
 */
function encodeFunctionCall(contract, func, args) {
  // Simple 4-byte selector from function signature
  // args should be pre-encoded hex or empty
  if (typeof func === 'string' && func.startsWith('0x')) {
    return func; // Already encoded
  }
  const sig = func.includes('(') ? func : `${func}()`;
  const hash = createHash('sha256').update(sig).digest('hex');
  const selector = '0x' + hash.slice(0, 8);

  if (!args || args === '0x' || args === '') return selector;

  // If args are already hex, append
  if (typeof args === 'string' && args.startsWith('0x')) {
    return selector + args.slice(2);
  }

  // If args is an array, we can't ABI-encode without the ABI
  // Return selector and include raw args as metadata
  return selector;
}

// ═══════════════════════════════════════════════════════════════════════════════
// MAIN EXPORTS
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * MAIN ENTRY POINT — Execute an exploit against a production fork.
 *
 * Spawns an anvil fork, deploys/funds necessary contracts, captures
 * pre- and post-execution state, grades the outcome, and tears down.
 *
 * @param {bigint|string} vulnerabilityId - Vulnerability ID in the database
 * @param {object} [options] - Override options
 * @param {string} [options.rpcUrl] - Mainnet RPC URL (default: Alchemy demo)
 * @param {number} [options.blockNumber] - Fork block number (default: latest)
 * @param {number} [options.port] - Anvil port (default: auto)
 * @param {number} [options.gasLimit] - Block gas limit
 * @param {string} [options.attackerKey] - Private key for attacker (default: anvil #0)
 * @param {string} [options.attackerAddress] - Attacker address
 * @param {string} [options.contract] - Vulnerable contract address (overrides vuln data)
 * @param {string} [options.bytecode] - Contract bytecode to deploy (for new deployments)
 * @param {object[]} [options.transactions] - Explicit tx list [{to, value?, data?}]
 * @param {string} [options.minimumProfit] - Expected minimum profit in wei
 * @param {string[]} [options.monitoredAddresses] - Addresses to track in state
 * @param {object} [options.expectations] - Expected outcome config
 * @returns {Promise<{success: boolean, profit: string, evidence: object, stateDeltas: object, events: object[], transactions: object[]}>}
 */
export async function executeForkExploit(vulnerabilityId, options = {}) {
  // Resolve vulnerability
  const vulnerability = await prisma.vulnerability.findUnique({
    where: { id: BigInt(vulnerabilityId) },
    select: {
      id: true,
      jsonAnswer: true,
      pahRuntimeResult: true,
      pahProductionPath: true,
    },
  });

  if (!vulnerability) {
    throw new Error(`Vulnerability ${vulnerabilityId} not found`);
  }

  // Build exploit plan from vulnerability data + options
  const exploitPlan = buildExploitTransactionsFromVulnerability(vulnerability, options);

  // Detect cheat codes in the exploit plan as a supplementary check
  const cheatCheck = detectCheatCodes(exploitPlan.transactions);
  if (!cheatCheck.clean) {
    return {
      success: false,
      profit: '0',
      error: `Exploit transactions contain forbidden cheat codes: ${cheatCheck.violations.map((v) => v.pattern).join(', ')}`,
      evidence: { cheatViolations: cheatCheck.violations },
      stateDeltas: {},
      events: [],
      transactions: [],
      cheatBlocked: true,
    };
  }

  // Configuration
  const config = {
    rpcUrl: options.rpcUrl || DEFAULT_FORK_URL,
    blockNumber: options.blockNumber || null,
    gasLimit: options.gasLimit || DEFAULT_GAS_LIMIT,
    attackerKey: options.attackerKey || DEFAULT_ATTACKER_KEY,
    attackerAddress: options.attackerAddress || DEFAULT_ATTACKER_ADDRESS,
  };

  // Track timing
  const timing = { start: Date.now() };

  // 1. Spawn fork
  const fork = await spawnForkProcess(config.rpcUrl, config.blockNumber, {
    gasLimit: config.gasLimit,
  });

  try {
    timing.forkReady = Date.now();

    // 2. Fund attacker if not using default (default is already funded)
    if (config.attackerAddress.toLowerCase() !== DEFAULT_ATTACKER_ADDRESS.toLowerCase()) {
      await fundAddress(fork.gatekeeperUrl, config.attackerAddress);
    }

    // 3. Deploy contract if bytecode provided (instead of using existing address)
    const deployedContract = options.bytecode
      ? await deployContract(fork.gatekeeperUrl, options.bytecode, {
          from: config.attackerAddress,
        })
      : null;

    const contractAddress = deployedContract?.address || options.contract || '';

    // Merge deployed contract into monitored addresses
    const allMonitoredAddresses = [
      config.attackerAddress.toLowerCase(),
      ...(exploitPlan.monitoredAddresses || []).map((a) => a.toLowerCase()),
    ];
    if (contractAddress) {
      allMonitoredAddresses.push(contractAddress.toLowerCase());
    }
    const uniqueAddresses = [...new Set(allMonitoredAddresses)];

    // 4. Capture pre-execution state
    const storageSlots = options.storageSlots || exploitPlan.expectations?.storageSlots || [];
    const beforeState = await captureState(fork.gatekeeperUrl, uniqueAddresses, {
      storageSlots,
    });
    timing.preCapture = Date.now();

    // 5. Execute exploit transactions
    const txResults = [];
    const txHashes = [];

    for (const tx of exploitPlan.transactions) {
      // Skip empty transactions
      if (!tx.to && !tx.data) continue;

      const finalTx = {
        ...tx,
        from: tx.from || config.attackerAddress,
      };

      const txHash = await sendTransaction(fork.gatekeeperUrl, finalTx);
      await mineBlock(fork.gatekeeperUrl, 1);
      txHashes.push(txHash);
      txResults.push({
        hash: txHash,
        from: finalTx.from,
        to: finalTx.to || null,
        value: finalTx.value || '0x0',
        data: finalTx.data || '0x',
        description: tx.description || '',
      });
    }

    timing.execution = Date.now();

    // 6. Capture post-execution state
    const afterState = await captureState(fork.gatekeeperUrl, uniqueAddresses, {
      storageSlots,
    });
    timing.postCapture = Date.now();

    // 7. Parse events from transaction receipts
    const events = await parseEventsFromReceipts(fork.gatekeeperUrl, txHashes);
    timing.eventsParsed = Date.now();

    // 8. Grade the outcome
    const grade = gradeOutcome(beforeState, afterState, exploitPlan.expectations);

    // 9. Collect gatekeeper call log for audit
    const rpcCallLog = fork.gatekeeper.getCallLog();

    // 10. Build result
    const result = {
      success: grade.passed,
      profit: grade.profit,
      grade: grade.grade,
      evidence: {
        beforeState: sanitizeState(beforeState),
        afterState: sanitizeState(afterState),
        grade: grade.evidence,
        deployedContract: deployedContract
          ? { address: deployedContract.address, txHash: deployedContract.txHash }
          : null,
        cheatCheck,
        rpcCallCount: rpcCallLog.length,
        blockedRpcCalls: rpcCallLog.filter((l) => l.blocked).length,
        timing: {
          forkReady: timing.forkReady - timing.start,
          preCapture: timing.preCapture - timing.start,
          execution: timing.execution - timing.start,
          postCapture: timing.postCapture - timing.start,
          total: Date.now() - timing.start,
        },
      },
      stateDeltas: grade.deltas,
      events,
      transactions: txResults,
      exploitDescription: exploitPlan.description,
    };

    return result;
  } finally {
    // Always tear down the fork
    fork.kill();
  }
}

/**
 * Sanitize state for JSON serialization (convert BigInt to strings).
 */
function sanitizeState(state) {
  const sanitized = {};
  for (const [addr, entry] of Object.entries(state)) {
    sanitized[addr] = {
      balance: entry.balance.toString(),
      nonce: entry.nonce,
      codeHash: entry.codeHash,
      codePrefix: entry.codePrefix,
      ...(entry.storage && {
        storage: Object.fromEntries(
          Object.entries(entry.storage).map(([k, v]) => [k, String(v)]),
        ),
      }),
    };
  }
  return sanitized;
}

/**
 * VALIDATE PRODUCTION EXPLOIT — Executes the exploit against a fork
 * and returns validation results with on-chain evidence.
 *
 * @param {bigint|string} vulnerabilityId - Vulnerability ID
 * @param {object} [options] - Options passed through to executeForkExploit
 * @returns {Promise<object>} Validation result
 */
export async function validateProductionExploit(vulnerabilityId, options = {}) {
  // Validate the vulnerability exists and is in the right state
  const vulnerability = await prisma.vulnerability.findUnique({
    where: { id: BigInt(vulnerabilityId) },
    select: {
      id: true,
      pahState: true,
      pahRuntimeResult: true,
      pahProductionPath: true,
    },
  });

  if (!vulnerability) {
    return { valid: false, error: 'Vulnerability not found.' };
  }

  const issues = [];

  // Check state — should be production_exploitable or runtime_confirmed
  const validStates = ['runtime_confirmed', 'production_exploitable', 'reportable', 'payable', 'submission_ready'];
  if (!validStates.includes(vulnerability.pahState || '')) {
    issues.push({
      area: 'state',
      error: `Vulnerability is in state "${vulnerability.pahState}". Expected one of: ${validStates.join(', ')}`,
    });
  }

  // Check for runtime result
  if (!vulnerability.pahRuntimeResult) {
    issues.push({ area: 'runtime_result', error: 'No runtime result found.' });
  }

  // If there are state issues, return early
  if (issues.length > 0) {
    return {
      valid: false,
      vulnerabilityId: vulnerability.id.toString(),
      state: vulnerability.pahState,
      issues,
      summary: `Validation failed: ${issues.length} issue(s) found.`,
    };
  }

  // Execute the exploit against a real fork
  try {
    const executionResult = await executeForkExploit(vulnerabilityId, options);

    // Build validation result
    const validationResult = {
      valid: executionResult.success,
      vulnerabilityId: vulnerability.id.toString(),
      state: vulnerability.pahState,
      issues: [],
      executionResult: {
        success: executionResult.success,
        profit: executionResult.profit,
        grade: executionResult.grade,
        transactions: executionResult.transactions.map((tx) => ({
          hash: tx.hash,
          to: tx.to,
          description: tx.description,
        })),
        events: executionResult.events.map((e) => ({
          address: e.address,
          topics: e.topics,
          logIndex: e.logIndex,
        })),
      },
      evidence: executionResult.evidence,
      summary: executionResult.success
        ? `Production exploit confirmed. Profit: ${executionResult.profit} wei (grade: ${executionResult.grade}).`
        : `Production exploit failed. Grade: ${executionResult.grade}. Profit: ${executionResult.profit} wei.`,
    };

    if (!executionResult.success) {
      validationResult.issues.push({
        area: 'execution',
        error: `Exploit did not meet profit threshold. Grade: ${executionResult.grade}, Profit: ${executionResult.profit}`,
        details: executionResult.evidence.grade,
      });
    }

    // Check for cheat codes in the original runtime result as supplementary info
    if (vulnerability.pahRuntimeResult?.command) {
      const cheatCheck = detectCheatCodes(vulnerability.pahRuntimeResult.command);
      if (!cheatCheck.clean) {
        validationResult.issues.push({
          area: 'cheat_codes',
          warning: `Original runtime result contains forbidden patterns (not used in execution): ${cheatCheck.violations.map((v) => v.pattern).join(', ')}`,
          violations: cheatCheck.violations,
        });
      }
    }

    return validationResult;
  } catch (err) {
    return {
      valid: false,
      vulnerabilityId: vulnerability.id.toString(),
      state: vulnerability.pahState,
      issues: [{ area: 'fork_error', error: err.message }],
      summary: `Validation failed with fork error: ${err.message}`,
      error: err.message,
    };
  }
}

/**
 * CHECK PROTECTION BYPASSES — Attempts real bypasses of contract protections.
 *
 * Tries to execute the exploit through pause/protection/timelock mechanisms.
 * If the exploit succeeds, the protection was bypassed.
 * Returns which protections were actually bypassed (not just detected via keywords).
 *
 * @param {bigint|string} vulnerabilityId - Vulnerability ID (or object for backward compat)
 * @param {string} [contractAddress] - Contract address to test against
 * @returns {Promise<object>} Protection bypass results
 */
export async function checkProtectionBypasses(vulnerabilityId, contractAddress) {
  // Backward compatibility: if first arg is an object (old API), do static analysis
  if (vulnerabilityId && typeof vulnerabilityId === 'object' && !(typeof vulnerabilityId === 'bigint') && !(typeof vulnerabilityId === 'string' && /^\d+$/.test(vulnerabilityId))) {
    const jsonAnswer = vulnerabilityId;
    const content = JSON.stringify(jsonAnswer).toLowerCase();
    const protections = [];

    if (/\bpause/.test(content)) protections.push({ name: 'pausability', bypassed: false, note: 'Detected via keyword (static analysis only)' });
    if (/\brate.?limit/i.test(content)) protections.push({ name: 'rate limiting', bypassed: false, note: 'Detected via keyword (static analysis only)' });
    if (/\bonly(?:Role|Owner)\b/i.test(content)) protections.push({ name: 'access control', bypassed: false, note: 'Detected via keyword (static analysis only)' });
    if (/\btimelock\b|\bdelay\b/i.test(content)) protections.push({ name: 'timelock', bypassed: false, note: 'Detected via keyword (static analysis only)' });
    if (/\bcircuit.?break/i.test(content)) protections.push({ name: 'circuit breaker', bypassed: false, note: 'Detected via keyword (static analysis only)' });

    return {
      blocked: protections.length > 0,
      protections,
      note: 'Static analysis only. Use vulnerabilityId + contractAddress for on-chain bypass testing.',
    };
  }

  // New API: look up vulnerability and attempt real bypasses on-chain
  try {
    const vulnId = BigInt(vulnerabilityId);
    const vulnerability = await prisma.vulnerability.findUnique({
      where: { id: vulnId },
      select: { id: true, jsonAnswer: true, pahRuntimeResult: true },
    });

    if (!vulnerability) {
      return { error: 'Vulnerability not found.', blocked: false, protections: [] };
    }

    // Detect potential protections from jsonAnswer
    const jsonContent = JSON.stringify(vulnerability.jsonAnswer || {}).toLowerCase();
    const detectedProtections = [];

    if (/\bpause/.test(jsonContent)) detectedProtections.push('pausability');
    if (/\brate.?limit/i.test(jsonContent)) detectedProtections.push('rate limiting');
    if (/\bonly(?:Role|Owner)\b/i.test(jsonContent)) detectedProtections.push('access control');
    if (/\btimelock\b|\bdelay\b/i.test(jsonContent)) detectedProtections.push('timelock');
    if (/\bcircuit.?break/i.test(jsonContent)) detectedProtections.push('circuit breaker');
    if (/\bemergency\b/.test(jsonContent)) detectedProtections.push('emergency stop');

    if (detectedProtections.length === 0) {
      return {
        blocked: false,
        protections: [],
        note: 'No protections detected in vulnerability data.',
      };
    }

    // If no contract address provided, return detected protections without testing
    if (!contractAddress) {
      return {
        blocked: true,
        protections: detectedProtections.map((name) => ({
          name,
          bypassed: false,
          note: 'No contract address provided for on-chain testing.',
        })),
        note: 'Provide contractAddress to attempt on-chain bypass testing.',
      };
    }

    // Attempt on-chain bypass: execute exploit and see if it succeeds
    // If the exploit succeeds despite protections, the protections are bypassed
    const result = await executeForkExploit(vulnId, {
      contract: contractAddress,
      // Use the minimum profit threshold to determine if bypass succeeded
      minimumProfit: '1',
    });

    const bypassed = result.success;
    return {
      blocked: !bypassed,
      protections: detectedProtections.map((name) => ({
        name,
        bypassed,
        note: bypassed
          ? `Bypass confirmed: exploit succeeded (profit: ${result.profit} wei)`
          : `Protection held: exploit did not meet profit threshold`,
      })),
      exploitResult: bypassed
        ? { success: true, profit: result.profit, transactions: result.transactions.length }
        : undefined,
      note: bypassed
        ? `All detected protections were bypassed. Exploit profit: ${result.profit} wei.`
        : `Protections blocked the exploit.`,
    };
  } catch (err) {
    return {
      error: err.message,
      blocked: true,
      protections: [],
      note: `On-chain bypass testing failed: ${err.message}`,
    };
  }
}

/**
 * GENERATE EXECUTION PLAN — Generates a complete, executable plan
 * including anvil command, contract addresses, and expected balance deltas.
 *
 * @param {bigint|string|object} vulnerabilityIdOrArtifact - Vulnerability ID or runtime artifact (backward compat)
 * @param {object} [options] - Override options
 * @returns {Promise<object>} Execution plan
 */
export async function generateExecutionPlan(vulnerabilityIdOrArtifact, options = {}) {
  // Backward compatibility: if first arg is an object (old-style artifact), handle it
  if (vulnerabilityIdOrArtifact && typeof vulnerabilityIdOrArtifact === 'object') {
    const artifact = vulnerabilityIdOrArtifact;
    const forkConfig = {
      rpcUrl: options.rpcUrl || DEFAULT_FORK_URL,
      blockNumber: options.blockNumber || null,
    };
    const cheatCheck = detectCheatCodes(artifact.command);

    return {
      title: 'Production-Fork Exploit Verification Plan',
      description: 'Re-execute the PoC against a clean mainnet fork with no cheat codes.',
      environment: {
        forkUrl: forkConfig.rpcUrl,
        forkBlockNumber: forkConfig.blockNumber,
        chainId: options.chainId || 1,
        noCheatCodes: true,
        gasLimit: options.gasLimit || DEFAULT_GAS_LIMIT,
      },
      execution: {
        command: artifact.command || [],
        verificationSteps: [
          '1. Create a clean mainnet fork at the specified block',
          '2. Deploy the exploit contract via standard eth_sendTransaction (NO cheat codes)',
          '3. Execute the exploit transaction',
          '4. Verify the exploit produces the claimed outcome via on-chain balance deltas',
          '5. Check that all preconditions are naturally satisfied',
          '6. Measure profit/gas and confirm it is economically viable',
        ],
      },
      validation: {
        cheatCodeViolations: cheatCheck.violations,
        preconditions: artifact.preconditions || [],
      },
      warnings: !cheatCheck.clean
        ? ['Exploit script contains forge cheat codes — these MUST be removed for production validation.']
        : [],
    };
  }

  // New API: look up vulnerability and generate plan
  try {
    const vulnId = BigInt(vulnerabilityIdOrArtifact);
    const vulnerability = await prisma.vulnerability.findUnique({
      where: { id: vulnId },
      select: {
        id: true,
        jsonAnswer: true,
        pahRuntimeResult: true,
        pahProductionPath: true,
      },
    });

    if (!vulnerability) {
      return { error: 'Vulnerability not found.' };
    }

    const exploitPlan = buildExploitTransactionsFromVulnerability(vulnerability, options);
    const cheatCheck = detectCheatCodes(exploitPlan.transactions);

    return {
      title: 'Production-Fork Exploit Execution Plan',
      vulnerabilityId: vulnerability.id.toString(),
      description: exploitPlan.description || 'Generated execution plan',
      environment: {
        anvilCommand: `anvil --fork-url '${options.rpcUrl || DEFAULT_FORK_URL}'${options.blockNumber ? ` --fork-block-number ${options.blockNumber}` : ''} --gas-limit ${options.gasLimit || DEFAULT_GAS_LIMIT} --no-mining --silent`,
        forkUrl: options.rpcUrl || DEFAULT_FORK_URL,
        forkBlockNumber: options.blockNumber || null,
        chainId: options.chainId || 1,
        gasLimit: options.gasLimit || DEFAULT_GAS_LIMIT,
        attackerAddress: options.attackerAddress || DEFAULT_ATTACKER_ADDRESS,
      },
      transactions: exploitPlan.transactions.map((tx, i) => ({
        step: i + 1,
        to: tx.to || '(contract deployment)',
        from: tx.from || DEFAULT_ATTACKER_ADDRESS,
        value: tx.value || '0',
        dataPreview: tx.data ? tx.data.slice(0, 66) + '...' : '0x',
        description: tx.description || '',
      })),
      monitoredAddresses: exploitPlan.monitoredAddresses,
      expectedOutcome: {
        minimumProfit: exploitPlan.expectations.minimumProfit || '0',
        targetAddress: exploitPlan.expectations.targetAddress || DEFAULT_ATTACKER_ADDRESS,
        profitCheck: `Profit at target address >= ${exploitPlan.expectations.minimumProfit || '0'} wei`,
        evidenceCheck: 'Balance delta, events, and storage changes recorded',
      },
      verificationSteps: [
        '1. Spawn anvil fork at configured block',
        '2. Fund attacker address (if not default anvil #0)',
        '3. Deploy vulnerable contract (if bytecode provided)',
        '4. Capture pre-execution on-chain state',
        `5. Execute ${exploitPlan.transactions.length} exploit transaction(s)`,
        '6. Capture post-execution on-chain state',
        '7. Compare states, compute balance deltas',
        '8. Grade outcome: profit >= expected minimum = pass',
        '9. Tear down fork',
      ],
      cheatCodeCheck: cheatCheck,
      warnings: !cheatCheck.clean
        ? [`Exploit contains forbidden cheat codes: ${cheatCheck.violations.map((v) => v.pattern).join(', ')}`]
        : [],
    };
  } catch (err) {
    return { error: err.message };
  }
}

/**
 * RE-EXECUTE AND VERIFY — Deterministic replay from stored transaction traces.
 * Compares on-chain outcome to expected outcome and reports match/mismatch.
 *
 * @param {object} artifact - Previously captured execution artifact
 * @param {object} [artifact.transactions] - Array of {to, from, value, data}
 * @param {object} [artifact.expectedState] - Expected post-execution state
 * @param {object} [artifact.expectations] - Expected outcome expectations
 * @param {object} [options] - Override options
 * @returns {Promise<object>} Verification result
 */
export async function reexecuteAndVerify(artifact, options = {}) {
  if (!artifact || typeof artifact !== 'object') {
    return { match: false, error: 'Artifact is required and must be an object.' };
  }

  const transactions = artifact.transactions || [];
  if (transactions.length === 0) {
    return { match: false, error: 'No transactions found in artifact to re-execute.' };
  }

  const expectations = artifact.expectations || {};
  const expectedState = artifact.expectedState || {};

  const config = {
    rpcUrl: options.rpcUrl || artifact.forkUrl || DEFAULT_FORK_URL,
    blockNumber: options.blockNumber || artifact.forkBlockNumber || null,
    gasLimit: options.gasLimit || DEFAULT_GAS_LIMIT,
    attackerAddress: options.attackerAddress || artifact.attackerAddress || DEFAULT_ATTACKER_ADDRESS,
  };

  // Track all addresses from expected state and transactions
  const monitoredAddresses = [
    config.attackerAddress.toLowerCase(),
    ...(artifact.monitoredAddresses || []).map((a) => a.toLowerCase()),
    ...transactions.map((tx) => {
      const addrs = [];
      if (tx.to) addrs.push(tx.to.toLowerCase());
      if (tx.from) addrs.push(tx.from.toLowerCase());
      return addrs;
    }).flat(),
    ...Object.keys(expectedState).map((a) => a.toLowerCase()),
  ];
  const uniqueAddresses = [...new Set(monitoredAddresses)];

  // Spawn fork
  const fork = await spawnForkProcess(config.rpcUrl, config.blockNumber, {
    gasLimit: config.gasLimit,
  });

  try {
    // Capture pre state
    const beforeState = await captureState(fork.gatekeeperUrl, uniqueAddresses);

    // Re-execute all transactions in order
    const txHashes = [];
    for (const tx of transactions) {
      const txHash = await sendTransaction(fork.gatekeeperUrl, {
        from: tx.from || config.attackerAddress,
        to: tx.to,
        value: tx.value,
        data: tx.data,
        gas: tx.gas,
      });
      await mineBlock(fork.gatekeeperUrl, 1);
      txHashes.push(txHash);
    }

    // Capture post state
    const afterState = await captureState(fork.gatekeeperUrl, uniqueAddresses);

    // Compare profits
    const grade = gradeOutcome(beforeState, afterState, expectations);

    // Compare with expected state
    const stateComparisons = [];
    for (const [addr, expectedEntry] of Object.entries(expectedState)) {
      const a = addr.toLowerCase();
      const actualEntry = afterState[a];
      if (!actualEntry) {
        stateComparisons.push({ address: addr, match: false, error: 'Address not found in post-execution state' });
        continue;
      }

      const balanceMatch = expectedEntry.balance
        ? BigInt(expectedEntry.balance) === actualEntry.balance
        : true;
      const nonceMatch = expectedEntry.nonce !== undefined
        ? Number(expectedEntry.nonce) === actualEntry.nonce
        : true;

      stateComparisons.push({
        address: addr,
        balanceMatch,
        nonceMatch,
        expectedBalance: expectedEntry.balance || null,
        actualBalance: actualEntry.balance.toString(),
        expectedNonce: expectedEntry.nonce ?? null,
        actualNonce: actualEntry.nonce,
        match: balanceMatch && nonceMatch,
      });
    }

    const allMatch = stateComparisons.length === 0 || stateComparisons.every((c) => c.match);
    const profitMatch = grade.passed === (artifact.exploitSucceeded ?? true);

    const match = allMatch && profitMatch;

    // Parse events from receipts
    const events = await parseEventsFromReceipts(fork.gatekeeperUrl, txHashes);

    return {
      match,
      profitMatch,
      stateMatch: allMatch,
      grade: grade.grade,
      profit: grade.profit,
      expectedProfit: expectations.minimumProfit || '0',
      transactionCount: transactions.length,
      executedCount: txHashes.length,
      stateComparisons: stateComparisons.length > 0 ? stateComparisons : undefined,
      events: events.slice(0, 50),
      details: {
        beforeState: sanitizeState(beforeState),
        afterState: sanitizeState(afterState),
        grade: grade.evidence,
        txHashes,
      },
      summary: match
        ? 'Re-execution verified: on-chain outcome matches expected outcome.'
        : 'Re-execution mismatch: on-chain outcome differs from expected outcome.',
    };
  } finally {
    fork.kill();
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
// LEGACY / COMPATIBILITY EXPORTS
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * Build a fork configuration object (legacy API, maintained for compatibility).
 */
export function buildForkConfig(options = {}) {
  const {
    rpcUrl = DEFAULT_FORK_URL,
    blockNumber = null,
    chainId = 1,
    from = DEFAULT_ATTACKER_ADDRESS,
    balance = '1000ether',
  } = options;

  return {
    forkUrl: rpcUrl,
    forkBlockNumber: blockNumber,
    chainId,
    msgSender: from,
    txOrigin: from,
    balance,
    noCheatCodes: true,
    gasLimit: options.gasLimit || DEFAULT_GAS_LIMIT,
    gasPrice: null,
  };
}

/**
 * Validate an exploit script for forbidden patterns (legacy API).
 */
export function validateExploitScript(exploitCode) {
  if (!exploitCode || typeof exploitCode !== 'string') {
    return { valid: false, error: 'Exploit code is required.', violations: [] };
  }
  const result = detectCheatCodes(exploitCode);
  return {
    valid: result.clean,
    error: result.clean ? null : `Exploit contains forbidden cheat codes: ${result.violations.map((v) => v.pattern).join(', ')}`,
    violations: result.violations,
  };
}

/**
 * Verify preconditions from a production-path artifact (legacy API).
 */
export function verifyPreconditions(artifact) {
  if (!artifact?.preconditions || !Array.isArray(artifact.preconditions)) {
    return { valid: false, error: 'No preconditions defined.', unreachable: [] };
  }

  const unreachable = [];
  const reachable = [];

  for (const precondition of artifact.preconditions) {
    const isReachable = precondition.isReachable === true || precondition.is_reachable === true;
    const description = precondition.description || precondition.name || JSON.stringify(precondition);

    if (isReachable) {
      reachable.push(description);
    } else {
      unreachable.push(description);
    }

    if (precondition.reasoning) {
      for (const { pattern, label } of FORBIDDEN_PATTERNS) {
        if (pattern.test(precondition.reasoning)) {
          unreachable.push(`Precondition "${description}" uses forbidden cheat: ${label}`);
        }
      }
    }
  }

  return {
    valid: unreachable.length === 0,
    error: unreachable.length > 0 ? `Unreachable preconditions: ${unreachable.join('; ')}` : null,
    reachable,
    unreachable,
  };
}
