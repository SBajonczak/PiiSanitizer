import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createPiiLogger,
  createSanitizer,
  defaultRules,
  sanitize,
} from '../src/index.js';

test('masks common PII in plain log messages', () => {
  const result = sanitize('Contact jane.doe@example.com or +49 170 1234567 with card 4111 1111 1111 1111.');

  assert.equal(
    result,
    'Contact [EMAIL] or [PHONE] with card [CREDIT_CARD].'
  );
});

test('recursively masks configured sensitive object keys without mutating the original value', () => {
  const input = {
    user: {
      name: 'Jane Doe',
      email: 'jane.doe@example.com',
      password: 'correct-horse-battery-staple',
      profile: {
        phone: '+49 170 1234567',
      },
    },
    authorization: 'Bearer super-secret-token',
  };

  const output = sanitize(input);

  assert.deepEqual(output, {
    user: {
      name: 'Jane Doe',
      email: '[EMAIL]',
      password: '[REDACTED]',
      profile: {
        phone: '[PHONE]',
      },
    },
    authorization: '[REDACTED]',
  });

  assert.equal(input.user.password, 'correct-horse-battery-staple');
  assert.equal(input.user.email, 'jane.doe@example.com');
});

test('supports custom config rules for domain specific identifiers', () => {
  const sanitizer = createSanitizer({
    rules: [
      ...defaultRules,
      {
        name: 'sapPersonnelNumber',
        type: 'regex',
        pattern: '\\bPERNR[ -]?\\d{8}\\b',
        replacement: '[SAP_PERSONNEL_NUMBER]',
      },
      {
        name: 'employeeIdKey',
        type: 'key',
        keys: ['employeeId', 'pernr'],
        replacement: '[EMPLOYEE_ID]',
      },
    ],
  });

  assert.equal(
    sanitizer.sanitize('Employee PERNR 12345678 requested access.'),
    'Employee [SAP_PERSONNEL_NUMBER] requested access.'
  );

  assert.deepEqual(
    sanitizer.sanitize({ employeeId: '12345678', department: 'IT' }),
    { employeeId: '[EMPLOYEE_ID]', department: 'IT' }
  );
});

test('logger sanitizes every argument before passing it to the sink', () => {
  const records = [];
  const logger = createPiiLogger({
    sink: (record) => records.push(record),
  });

  logger.info('Login for jane.doe@example.com', {
    password: 'secret',
    token: 'abc123',
    nested: { phone: '+49 170 1234567' },
  });

  assert.equal(records.length, 1);
  assert.equal(records[0].level, 'info');
  assert.deepEqual(records[0].args, [
    'Login for [EMAIL]',
    {
      password: '[REDACTED]',
      token: '[REDACTED]',
      nested: { phone: '[PHONE]' },
    },
  ]);
});

test('logger can emit JSON lines for container logging', () => {
  const lines = [];
  const logger = createPiiLogger({
    format: 'json',
    sink: (line) => lines.push(line),
  });

  logger.warn('Failed payment for jane.doe@example.com', { card: '4111 1111 1111 1111' });

  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.level, 'warn');
  assert.deepEqual(parsed.args, ['Failed payment for [EMAIL]', { card: '[CREDIT_CARD]' }]);
  assert.equal(typeof parsed.timestamp, 'string');
});

test('json logger works with the default console sink', () => {
  const lines = [];
  const originalLog = console.log;
  console.log = (line) => lines.push(line);

  try {
    const logger = createPiiLogger({ format: 'json' });
    logger.info('Email jane.doe@example.com');
  } finally {
    console.log = originalLog;
  }

  const parsed = JSON.parse(lines[0]);
  assert.equal(parsed.level, 'info');
  assert.deepEqual(parsed.args, ['Email [EMAIL]']);
});
