const { loadEnv } = require('../src/config/env');
const { connectDB, disconnectDB } = require('../src/config/db');
const { AuditEvent } = require('../src/models/AuditEvent');
const {
  AuditChainHead,
  GENESIS_HASH,
  GLOBAL_CHAIN_ID,
} = require('../src/models/AuditChainHead');
const { verifyEventCrypto } = require('../src/utils/auditCrypto');

const run = async () => {
  loadEnv();

  const secret = process.env.AUDIT_HMAC_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error('AUDIT_HMAC_SECRET is missing or invalid.');
  }

  await connectDB();

  try {
    const [events, head] = await Promise.all([
      AuditEvent.find({}).sort({ seq: 1 }).lean(),
      AuditChainHead.findById(GLOBAL_CHAIN_ID).lean(),
    ]);

    let sequenceErrors = [];
    let previousHashErrors = [];
    let hashErrors = [];
    let hmacErrors = [];

    let expectedPrevHash = GENESIS_HASH;

    for (let i = 0; i < events.length; i += 1) {
      const event = events[i];

      if (event.seq !== i + 1) {
        sequenceErrors.push({
          expected: i + 1,
          actual: event.seq,
        });
      }

      if (event.prevHash !== expectedPrevHash) {
        previousHashErrors.push(event.seq);
      }

      const result = verifyEventCrypto({
        event,
        hmacSecret: secret,
      });

      if (!result.hashValid) {
        hashErrors.push(event.seq);
      }

      if (!result.hmacValid) {
        hmacErrors.push(event.seq);
      }

      expectedPrevHash = event.entryHash;
    }

    const finalEvent = events[events.length - 1] || null;

    const headValid = events.length === 0
      ? (!head || (head.lastSeq === 0 && head.lastHash === GENESIS_HASH))
      : Boolean(
          head &&
          finalEvent &&
          head.lastSeq === finalEvent.seq &&
          head.lastHash === finalEvent.entryHash
        );

    console.log('\n===== TRUSTVAULT AUDIT DIAGNOSTIC =====');
    console.log('Events found:', events.length);
    console.log('Sequence errors:', sequenceErrors);
    console.log('Previous-hash errors:', previousHashErrors);
    console.log('SHA-256 mismatch sequences:', hashErrors);
    console.log('HMAC mismatch sequences:', hmacErrors);
    console.log('Chain head valid:', headValid);
    console.log('Stored head sequence:', head?.lastSeq ?? null);
    console.log('Last event sequence:', finalEvent?.seq ?? null);
    console.log('=======================================\n');
  } finally {
    await disconnectDB();
  }
};

run().catch((error) => {
  console.error('Diagnostic failed:', error.message);
  process.exitCode = 1;
});
