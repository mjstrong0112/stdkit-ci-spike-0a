import assert from 'node:assert/strict';
import { test } from 'node:test';

import { greeting } from '../src/message.ts';

test('greeting addresses the supplied name', () => {
  assert.equal(greeting('sandbox'), 'Hello, sandbox.');
});

import { largeFixtureValue } from '../src/large.ts';
test('large fixture loads', () => { assert.equal(largeFixtureValue, 1505); });
