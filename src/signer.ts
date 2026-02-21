// QuantumShield SDK — 하이브리드 서명 (ECDSA + ML-DSA-65)
//
// UserOp.signature 레이아웃:
//   version(1B) + ecdsaSig(65B) + mldsaSig(3309B) = 3375B (하이브리드)
//   version(1B) + ecdsaSig(65B) = 66B (세션키)

import { ethers } from "ethers";
import { signMLDSA } from "./keygen.js";
import {
  VERSION_HYBRID,
  VERSION_PQC_ONLY,
  VERSION_SESSION_KEY,
  VERSION_ECDSA_ONLY,
} from "./constants.js";

/**
 * 하이브리드 서명 (0x01): ECDSA + ML-DSA-65
 * 계정 생성, Session Key 발급, 고액 TX 등에 사용
 *
 * @param ecdsaWallet ECDSA 지갑 (ethers.Wallet)
 * @param mldsaSecretKey ML-DSA 비밀키 (4032B)
 * @param userOpHash UserOp 해시 (32B)
 * @returns version(1) + ecdsaSig(65) + mldsaSig(3309) = 3375B
 */
export async function signHybrid(
  ecdsaWallet: ethers.Wallet,
  mldsaSecretKey: Uint8Array,
  userOpHash: Uint8Array,
): Promise<Uint8Array> {
  // 1) ECDSA 서명 (EIP-191 personal sign)
  const ecdsaSig = ethers.getBytes(
    await ecdsaWallet.signMessage(userOpHash),
  );

  // 2) ML-DSA-65 서명
  const mldsaSig = signMLDSA(mldsaSecretKey, userOpHash);

  // 3) version(1) + ecdsa(65) + mldsa(3309)
  const result = new Uint8Array(1 + ecdsaSig.length + mldsaSig.length);
  result[0] = VERSION_HYBRID;
  result.set(ecdsaSig, 1);
  result.set(mldsaSig, 1 + ecdsaSig.length);

  return result;
}

/**
 * PQC-only 서명 (0x02): ML-DSA-65 only
 * ECDSA가 양자 공격으로 뚫렸을 때 사용
 *
 * @param mldsaSecretKey ML-DSA 비밀키 (4032B)
 * @param userOpHash UserOp 해시 (32B)
 * @returns version(1) + mldsaSig(3309) = 3310B
 */
export function signPQCOnly(
  mldsaSecretKey: Uint8Array,
  userOpHash: Uint8Array,
): Uint8Array {
  const mldsaSig = signMLDSA(mldsaSecretKey, userOpHash);

  const result = new Uint8Array(1 + mldsaSig.length);
  result[0] = VERSION_PQC_ONLY;
  result.set(mldsaSig, 1);

  return result;
}

/**
 * Session Key 서명 (0x03): ECDSA only
 * 일상 TX에 사용 — 가장 저렴 (66B)
 *
 * @param sessionWallet Session Key 지갑
 * @param userOpHash UserOp 해시 (32B)
 * @param whitelistAddresses 화이트리스트 주소 (온체인 등록과 동일한 목록)
 * @returns version(1) + ecdsaSig(65) [+ whitelistData] = 66B+
 */
export async function signSessionKey(
  sessionWallet: ethers.Wallet | ethers.HDNodeWallet,
  userOpHash: Uint8Array,
  whitelistAddresses?: string[],
): Promise<Uint8Array> {
  // 1) Session Key의 ECDSA 서명
  const ecdsaSig = ethers.getBytes(
    await sessionWallet.signMessage(userOpHash),
  );

  // 2) 화이트리스트 데이터 (있으면 추가)
  let wlData: Uint8Array = new Uint8Array(0);
  if (whitelistAddresses && whitelistAddresses.length > 0) {
    // abi.encodePacked(address[]) — 각 주소 32바이트 패딩
    wlData = ethers.getBytes(
      ethers.AbiCoder.defaultAbiCoder().encode(
        whitelistAddresses.map(() => "address"),
        whitelistAddresses,
      ),
    );
  }

  // 3) version(1) + ecdsa(65) + wlData
  const result = new Uint8Array(1 + ecdsaSig.length + wlData.length);
  result[0] = VERSION_SESSION_KEY;
  result.set(ecdsaSig, 1);
  if (wlData.length > 0) {
    result.set(wlData, 1 + ecdsaSig.length);
  }

  return result;
}

/**
 * ECDSA-only 폴백 서명 (0xFF)
 * ML-DSA에 결함이 발견됐을 때 긴급 폴백
 *
 * @param ecdsaWallet ECDSA 지갑
 * @param userOpHash UserOp 해시 (32B)
 * @returns version(1) + ecdsaSig(65) = 66B
 */
export async function signECDSAOnly(
  ecdsaWallet: ethers.Wallet,
  userOpHash: Uint8Array,
): Promise<Uint8Array> {
  const ecdsaSig = ethers.getBytes(
    await ecdsaWallet.signMessage(userOpHash),
  );

  const result = new Uint8Array(1 + ecdsaSig.length);
  result[0] = VERSION_ECDSA_ONLY;
  result.set(ecdsaSig, 1);

  return result;
}
