const mongoose = require('mongoose');
const { SHA256_HEX_REGEX } = require('./AuditEvent');

const GENESIS_HASH = '0'.repeat(64);
const GLOBAL_CHAIN_ID = 'global';

const auditChainHeadSchema = new mongoose.Schema(
  {
    _id: {
      type: String,
      default: GLOBAL_CHAIN_ID,
    },
    lastSeq: {
      type: Number,
      required: true,
      default: 0,
      min: 0,
    },
    lastHash: {
      type: String,
      required: true,
      default: GENESIS_HASH,
      match: SHA256_HEX_REGEX,
    },
    updatedAt: {
      type: Date,
      required: true,
      default: Date.now,
    },
  },
  {
    timestamps: false,
  }
);

const AuditChainHead = mongoose.model('AuditChainHead', auditChainHeadSchema);

module.exports = {
  AuditChainHead,
  GENESIS_HASH,
  GLOBAL_CHAIN_ID,
};
