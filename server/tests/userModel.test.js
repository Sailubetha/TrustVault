const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { User } = require('../src/models/User');

describe('User Mongoose model', () => {
  it('normalizes email and strips passwordHash from JSON/Object serialization', async () => {
    const user = new User({
      name: '  Alice Example  ',
      email: '  Alice.Example@TrustVault.Test  ',
      passwordHash: '$2b$12$examplebcrypthashvalue012345678901234567890123456',
    });

    await user.validate();
    assert.equal(user.name, 'Alice Example');
    assert.equal(user.email, 'alice.example@trustvault.test');

    const json = user.toJSON();
    assert.equal(json.email, 'alice.example@trustvault.test');
    assert.equal(json.passwordHash, undefined);
    assert.equal(json.__v, undefined);
    assert.equal(typeof json.id, 'string');

    const obj = user.toObject();
    assert.equal(obj.passwordHash, undefined);
  });

  it('marks passwordHash with select: false and defines a unique email index', () => {
    const passwordPath = User.schema.path('passwordHash');
    assert.equal(passwordPath.options.select, false);

    const emailPath = User.schema.path('email');
    assert.equal(emailPath.options.unique, true);
    assert.equal(User.schema.options.timestamps, true);
  });

  it('rejects invalid email and missing required fields', async () => {
    const invalidUser = new User({
      name: 'A',
      email: 'not-an-email',
    });

    await assert.rejects(
      () => invalidUser.validate(),
      (err) => {
        assert.ok(err.errors.name);
        assert.ok(err.errors.email);
        assert.ok(err.errors.passwordHash);
        return true;
      }
    );
  });
});
