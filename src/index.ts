// QuantumShield SDK — 공개 API

// 키 생성 + KeyStore
export {
  generateMLDSAKeyPair,
  signMLDSA,
  verifyMLDSA,
  generateKeySet,
  exportKeyStore,
  importKeyStore,
  type MLDSAKeyPair,
  type QuantumShieldKeySet,
  type KeyStoreData,
} from "./keygen.js";

// 서명
export {
  signHybrid,
  signPQCOnly,
  signSessionKey,
  signECDSAOnly,
} from "./signer.js";

// 계정 관리
export {
  createAccount,
  getAccountAddress,
  getAccountInfo,
  getAccountNonce,
  getAccountContract,
  type AccountInfo,
} from "./account.js";

// UserOp
export {
  buildUserOp,
  encodeExecute,
  encodeExecuteBatch,
  getUserOpHash,
  sendUserOp,
  attachSignature,
  type PackedUserOperation,
  type UserOpParams,
} from "./userOp.js";

// Session Key
export {
  generateSessionKey,
  generateDailySessionKey,
  buildRegisterSessionKeyCalldata,
  buildRevokeSessionKeyCalldata,
  signWithSessionKey,
  getSessionKeyInfo,
  type SessionKeyConfig,
  type SessionKeyBundle,
} from "./session.js";

// Paymaster
export {
  addPaymasterData,
  addSponsoredAccount,
  depositToPaymaster,
  getPaymasterBalance,
  isSponsored,
} from "./paymaster.js";

// 긴급 PQC 전환
export {
  getEmergencyMessageHash,
  requestEmergencyPQCSwitch,
  executeEmergencyPQCSwitch,
  getEmergencySwitchStatus,
} from "./emergency.js";

// 상수
export * from "./constants.js";
