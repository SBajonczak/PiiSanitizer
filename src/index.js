const DEFAULT_MASK = '[REDACTED]';

export const defaultRules = Object.freeze([
  {
    name: 'email',
    type: 'regex',
    pattern: '\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b',
    flags: 'gi',
    replacement: '[EMAIL]',
  },
  {
    name: 'creditCard',
    type: 'regex',
    pattern: '\\b(?:\\d[ -]*?){13,19}\\b',
    replacement: '[CREDIT_CARD]',
    validate: 'luhn',
  },
  {
    name: 'iban',
    type: 'regex',
    pattern: '\\b[A-Z]{2}\\d{2}[A-Z0-9]{4}(?: ?[A-Z0-9]{4}){2,7}\\b',
    flags: 'gi',
    replacement: '[IBAN]',
  },
  {
    name: 'phone',
    type: 'regex',
    pattern: '(?<!\\w)(?:\\+\\d{1,3}[ .-]?)?(?:\\(?\\d{2,5}\\)?[ .-]?){2,5}\\d{3,6}(?!\\w)',
    replacement: '[PHONE]',
    minDigits: 10,
  },
  {
    name: 'secretKeys',
    type: 'key',
    keys: [
      'password',
      'passwd',
      'pwd',
      'secret',
      'token',
      'accessToken',
      'refreshToken',
      'apiKey',
      'authorization',
      'cookie',
      'setCookie',
    ],
    replacement: DEFAULT_MASK,
  },
]);

export function createSanitizer(config = {}) {
  const options = normalizeConfig(config);

  function sanitizeValue(value, seen = new WeakMap()) {
    if (typeof value === 'string') {
      return sanitizeString(value, options.rules);
    }

    if (value === null || value === undefined) {
      return value;
    }

    if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') {
      return value;
    }

    if (value instanceof Date) {
      return new Date(value.getTime());
    }

    if (value instanceof Error) {
      return sanitizeError(value, seen, options);
    }

    if (Array.isArray(value)) {
      if (seen.has(value)) return '[Circular]';
      const copy = [];
      seen.set(value, copy);
      for (const item of value) {
        copy.push(sanitizeValue(item, seen));
      }
      return copy;
    }

    if (typeof value === 'object') {
      if (seen.has(value)) return '[Circular]';
      const copy = {};
      seen.set(value, copy);

      for (const [key, nestedValue] of Object.entries(value)) {
        const keyRule = findMatchingKeyRule(key, options.rules);
        copy[key] = keyRule
          ? replacementFor(keyRule, options.maskWith)
          : sanitizeValue(nestedValue, seen);
      }

      return copy;
    }

    return String(value);
  }

  return {
    sanitize: sanitizeValue,
    sanitizeString: (value) => sanitizeString(value, options.rules),
    rules: options.rules,
  };
}

export function sanitize(value, config = {}) {
  return createSanitizer(config).sanitize(value);
}

export function createPiiLogger(config = {}) {
  const sanitizer = createSanitizer(config);
  const sink = config.sink ?? defaultConsoleSink;
  const format = config.format ?? 'object';
  const clock = config.clock ?? (() => new Date());
  const baseFields = config.baseFields ?? {};

  function write(level, args) {
    const record = {
      ...baseFields,
      level,
      timestamp: clock().toISOString(),
      args: args.map((arg) => sanitizer.sanitize(arg)),
    };

    if (format === 'json') {
      sink(JSON.stringify(record));
      return;
    }

    sink(record);
  }

  return {
    trace: (...args) => write('trace', args),
    debug: (...args) => write('debug', args),
    info: (...args) => write('info', args),
    warn: (...args) => write('warn', args),
    error: (...args) => write('error', args),
    sanitize: sanitizer.sanitize,
  };
}

function normalizeConfig(config) {
  const maskWith = config.maskWith ?? DEFAULT_MASK;
  const rules = (config.rules ?? defaultRules)
    .filter((rule) => rule && rule.enabled !== false)
    .map((rule) => normalizeRule(rule, maskWith));

  return { maskWith, rules };
}

function normalizeRule(rule, maskWith) {
  if (rule.type === 'regex') {
    const flags = rule.flags ?? 'g';
    return {
      ...rule,
      replacement: replacementFor(rule, maskWith),
      regex: rule.pattern instanceof RegExp
        ? new RegExp(rule.pattern.source, ensureGlobalFlag(rule.pattern.flags))
        : new RegExp(rule.pattern, ensureGlobalFlag(flags)),
    };
  }

  if (rule.type === 'key') {
    return {
      ...rule,
      replacement: replacementFor(rule, maskWith),
      normalizedKeys: new Set((rule.keys ?? []).map(normalizeKey)),
    };
  }

  throw new Error(`Unsupported sanitizer rule type: ${rule.type}`);
}

function sanitizeString(value, rules) {
  let output = value;

  for (const rule of rules) {
    if (rule.type !== 'regex') continue;
    output = output.replace(rule.regex, (match) => {
      if (rule.validate === 'luhn' && !passesLuhn(match)) {
        return match;
      }

      if (rule.minDigits && digitsOnly(match).length < rule.minDigits) {
        return match;
      }

      return rule.replacement;
    });
  }

  return output;
}

function sanitizeError(error, seen, options) {
  const copy = {
    name: error.name,
    message: sanitizeString(error.message, options.rules),
  };

  if (error.stack) {
    copy.stack = sanitizeString(error.stack, options.rules);
  }

  for (const [key, value] of Object.entries(error)) {
    const keyRule = findMatchingKeyRule(key, options.rules);
    copy[key] = keyRule ? keyRule.replacement : sanitizeNested(value, seen, options);
  }

  return copy;
}

function sanitizeNested(value, seen, options) {
  if (typeof value === 'string') return sanitizeString(value, options.rules);
  if (value === null || value === undefined) return value;
  if (typeof value !== 'object') return value;
  if (seen.has(value)) return '[Circular]';

  if (Array.isArray(value)) {
    const copy = [];
    seen.set(value, copy);
    for (const item of value) copy.push(sanitizeNested(item, seen, options));
    return copy;
  }

  const copy = {};
  seen.set(value, copy);
  for (const [key, nestedValue] of Object.entries(value)) {
    const keyRule = findMatchingKeyRule(key, options.rules);
    copy[key] = keyRule ? keyRule.replacement : sanitizeNested(nestedValue, seen, options);
  }
  return copy;
}

function findMatchingKeyRule(key, rules) {
  const normalized = normalizeKey(key);
  return rules.find((rule) => rule.type === 'key' && rule.normalizedKeys.has(normalized));
}

function replacementFor(rule, maskWith) {
  return rule.replacement ?? maskWith;
}

function normalizeKey(key) {
  return String(key).replace(/[-_\s]/g, '').toLowerCase();
}

function ensureGlobalFlag(flags) {
  return flags.includes('g') ? flags : `${flags}g`;
}

function digitsOnly(value) {
  return String(value).replace(/\D/g, '');
}

function passesLuhn(value) {
  const digits = digitsOnly(value);
  if (digits.length < 13 || digits.length > 19) return false;

  let sum = 0;
  let shouldDouble = false;

  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = Number(digits[index]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }

  return sum % 10 === 0;
}

function defaultConsoleSink(record) {
  if (typeof record === 'string') {
    console.log(record);
    return;
  }

  const method = record.level === 'warn' || record.level === 'error' ? record.level : 'log';
  console[method](...record.args);
}
