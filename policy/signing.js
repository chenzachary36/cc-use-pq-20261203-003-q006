import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { canonical, digest } from './values.js';

// 本机合成采集端签章：所有密钥都在受信本地生成，只用于离线演示与记录完整性，
// 不代表真实设备凭据，也不会向任何网络端点发送数据。
export function generateSyntheticCollector() {
  const pair = generateKeyPairSync('ed25519');
  return {
    algorithm: 'ed25519',
    publicKey: pair.publicKey.export({ format: 'pem', type: 'spki' }),
    privateKey: pair.privateKey.export({ format: 'pem', type: 'pkcs8' })
  };
}

export function publicKeyFingerprint(publicKeyPem) {
  return digest(normalizePublicKey(publicKeyPem));
}

export function normalizePublicKey(publicKey) {
  const key = typeof publicKey === 'string' ? createPublicKey(publicKey) : publicKey;
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('collector_key_not_ed25519');
  }
  return key.export({ format: 'pem', type: 'spki' });
}

export function signContent(content, privateKeyPem) {
  const key = createPrivateKey(privateKeyPem);
  return sign(null, Buffer.from(canonical(content), 'utf8'), key).toString('hex');
}

export function verifyContent(content, signatureHex, publicKeyPem) {
  try {
    if (typeof signatureHex !== 'string' || !/^[0-9a-f]{128}$/.test(signatureHex)) return false;
    const key = normalizePublicKey(publicKeyPem);
    return verify(null, Buffer.from(canonical(content), 'utf8'), key, Buffer.from(signatureHex, 'hex'));
  } catch {
    return false;
  }
}
