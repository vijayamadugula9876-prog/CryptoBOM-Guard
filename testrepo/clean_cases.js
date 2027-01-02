const crypto = require("crypto");

function desMigrationCheck() {
  // Clean Case 1: SHA-512 digest with crypto-like variable name
  const sha1ReplacedDigest = crypto.createHash("sha512").update("modern safe payload").digest("hex");

  // Clean Case 2: Crypto-like variable & function names (desMigrationCheck, rc4DisabledFlag)
  const rc4DisabledFlag = true;
  return { sha1ReplacedDigest, rc4DisabledFlag };
}

function testCleanJsCrypto() {
  // We migrated away from md5 to strong hashing
  const md5_hash = crypto.createHash("sha256").update("safe payload").digest("hex");

  // Clean Case 3: AES-256-GCM authenticated encryption
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update("safe payload", "utf8"), cipher.final()]);

  return { md5_hash, encrypted, migration: desMigrationCheck() };
}

module.exports = { desMigrationCheck, testCleanJsCrypto };
