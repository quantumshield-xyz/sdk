// QuantumShield SDK — 상수 정의

// === 체인 ===
export const CHAIN_ID = 42069;

// === ERC-4337 ===
export const ENTRY_POINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032";

// === PQC 프리컴파일 ===
export const PQC_PRECOMPILE = "0x0000000000000000000000000000000000000101";

// === ML-DSA-65 크기 ===
export const MLDSA_PUBKEY_SIZE = 1952;
export const MLDSA_SIG_SIZE = 3309;
export const MLDSA_PRIVKEY_SIZE = 4032;

// === 서명 version 바이트 ===
export const VERSION_HYBRID = 0x01;        // ECDSA + ML-DSA-65
export const VERSION_PQC_ONLY = 0x02;      // ML-DSA-65 only
export const VERSION_SESSION_KEY = 0x03;   // Session Key (ECDSA only)
export const VERSION_ECDSA_ONLY = 0xff;    // ECDSA only (폴백)

// === 서명 크기 ===
export const ECDSA_SIG_SIZE = 65;
export const HYBRID_SIG_SIZE = 1 + ECDSA_SIG_SIZE + MLDSA_SIG_SIZE; // 3375
export const SESSION_SIG_SIZE = 1 + ECDSA_SIG_SIZE;                  // 66

// === ABI ===
export const SMART_ACCOUNT_ABI = [
  "function initialize(address _owner, address _keyBlob, address _verifier, address _factory)",
  "function validateUserOp(tuple(address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp, bytes32 userOpHash, uint256 missingAccountFunds) returns (uint256)",
  "function execute(address to, uint256 value, bytes data)",
  "function executeBatch(address[] targets, uint256[] values, bytes[] datas)",
  "function registerSessionKey(address key, uint48 validAfter, uint48 validUntil, uint96 maxValue, address[] whitelist)",
  "function revokeSessionKey(address key)",
  "function enablePQCOnly(bool enabled)",
  "function enableECDSAOnly(bool enabled)",
  "function rotatePQCKey(address newKeyBlob)",
  "function requestEmergencyPQCSwitch(bytes32 msgHash, bytes mldsaSig)",
  "function executeEmergencyPQCSwitch(bytes32 msgHash, bytes mldsaSig)",
  "function cancelEmergencyPQCSwitch()",
  "function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)",
  "function owner() view returns (address)",
  "function keyBlob() view returns (address)",
  "function keyBlobHash() view returns (bytes32)",
  "function pqcOnlyEnabled() view returns (bool)",
  "function ecdsaOnlyEnabled() view returns (bool)",
  "function sessionKeys(address) view returns (uint48 validAfter, uint48 validUntil, uint96 maxValue, bytes32 whitelistRoot)",
  "function pqcEmergencySwitchRequestedAt() view returns (uint256)",
  "event SessionKeyRegistered(address indexed key, uint48 validUntil, uint96 maxValue)",
  "event SessionKeyRevoked(address indexed key)",
  "event ModeChanged(string mode, bool enabled)",
  "event PQCKeyRotated(address indexed newKeyBlob, bytes32 newCodeHash)",
  "event EmergencyPQCSwitchRequested(uint256 timestamp)",
  "event EmergencyPQCSwitchCancelled()",
] as const;

export const FACTORY_ABI = [
  "function createAccount(address owner, bytes mldsaPubKey, address verifier, uint256 salt) returns (address)",
  "function getAddress(address owner, uint256 salt) view returns (address)",
  "function accountImplementation() view returns (address)",
] as const;

export const PAYMASTER_ABI = [
  "function addSponsoredAccount(address account)",
  "function deposit() payable",
  "function sponsoredAccounts(address) view returns (bool)",
  "function owner() view returns (address)",
  "function maxCostAllowed() view returns (uint256)",
] as const;

export const ENTRY_POINT_ABI = [
  "function handleOps(tuple(address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)[] ops, address beneficiary)",
  "function getUserOpHash(tuple(address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp) view returns (bytes32)",
  "function getNonce(address sender, uint192 key) view returns (uint256)",
  "function depositTo(address account) payable",
  "function balanceOf(address account) view returns (uint256)",
] as const;
