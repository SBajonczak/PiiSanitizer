# PiiSanitizer

Configurable PII-safe logging for Node.js.

The package sanitizes log messages before they leave your application. It masks common personal data in strings, redacts configured object keys, and supports custom rules for domain-specific identifiers such as SAP personnel numbers.

## Why

Most logging mistakes are boring and expensive: an email address in a debug message, a bearer token in a request object, a customer phone number in a payment failure. Once that data reaches your log platform, it gets copied into indexes, alerts, exports, dashboards, and backups.

The safer pattern is to sanitize at the logging boundary.

## Install

```bash
npm install
```

For now this repository is a runnable example package, not yet published to npm.

## Run tests

```bash
npm test
```

## Run the example

```bash
npm run example
```

Example output:

```json
{"service":"checkout-api","environment":"demo","level":"info","timestamp":"2026-01-01T10:00:00.000Z","args":["User [EMAIL] opened [SAP_PERSONNEL_NUMBER]",{"employeeId":"[EMPLOYEE_ID]","phone":"[PHONE]","authorization":"[REDACTED]"}]}
```

## Basic usage

```js
import { createPiiLogger } from './src/index.js';

const logger = createPiiLogger({ format: 'json' });

logger.info('Login for jane.doe@example.com', {
  password: 'correct-horse-battery-staple',
  phone: '+49 170 1234567',
});
```

The logger emits sanitized values:

```json
{
  "level": "info",
  "args": [
    "Login for [EMAIL]",
    {
      "password": "[REDACTED]",
      "phone": "[PHONE]"
    }
  ]
}
```

## Custom rules

You can combine the default rules with your own regex and key rules.

```js
import { createPiiLogger, defaultRules } from './src/index.js';

const logger = createPiiLogger({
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
```

## Default behavior

Built-in regex rules mask:

- email addresses
- credit card numbers that pass a Luhn check
- IBAN-like values
- phone numbers with at least ten digits

Built-in key rules redact common secret fields:

- `password`
- `secret`
- `token`
- `accessToken`
- `refreshToken`
- `apiKey`
- `authorization`
- `cookie`

Object key matching ignores case, spaces, dashes, and underscores, so `access_token`, `accessToken`, and `Access Token` are treated as the same key.

## Design limits

This is a safety net, not a legal compliance product.

You should still avoid logging full request objects, raw SAP payloads, payroll data, banking data, identity documents, or anything you would hate to see in a SIEM export. The point is to reduce accidental leakage at the boundary where logs are written.
