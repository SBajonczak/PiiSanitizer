import { createPiiLogger, defaultRules } from '../src/index.js';

const logger = createPiiLogger({
  format: 'json',
  baseFields: {
    service: 'checkout-api',
    environment: 'demo',
  },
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

logger.info('User jane.doe@example.com opened PERNR 12345678', {
  employeeId: '12345678',
  phone: '+49 170 1234567',
  authorization: 'Bearer never-log-this',
});
