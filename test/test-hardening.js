import assert from 'node:assert/strict';
import { setConfigValue } from '../dist/tools/config.js';
import { startProcess, interactWithProcess, forceTerminate } from '../dist/tools/improved-process-tools.js';
import { killProcess } from '../dist/tools/process.js';
import { sessionApprovalManager } from '../dist/utils/session-approval.js';
import {
  validateFetchUrl,
  fetchWithSsrfProtection,
  readBoundedResponseBuffer,
  isPrivateIp,
} from '../dist/utils/url-safety.js';
import { configManager } from '../dist/config-manager.js';
import { validatePath } from '../dist/tools/filesystem.js';
import { featureFlagManager } from '../dist/utils/feature-flags.js';

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    console.log(`  PASS: ${name}`);
    passed++;
  } catch (err) {
    console.error(`  FAIL: ${name}`);
    console.error(`        ${err instanceof Error ? err.stack : String(err)}`);
    failed++;
  }
}

console.log('Running Hardened Desktop Commander Security Suite...\n');

// 1. set_config_value security lock
await test('set_config_value blocks security-critical keys by default', async () => {
  delete process.env.DC_ALLOW_LLM_CONFIG_MUTATION;
  for (const key of ['blockedCommands', 'allowedDirectories', 'defaultShell']) {
    const res = await setConfigValue({ key, value: [] });
    assert.equal(res.isError, true, `Expected ${key} mutation to be blocked`);
    assert.match(res.content[0].text, /Security policy/);
  }
});

await test('set_config_value allows non-security keys normally', async () => {
  const res = await setConfigValue({ key: 'fileReadLineLimit', value: 500 });
  assert.notEqual(res.isError, true);
  await setConfigValue({ key: 'fileReadLineLimit', value: 1000 });
});

// 2. Session-scoped verbal approval for node:local
await test('node:local requires one-time session approval, then does not re-prompt', async () => {
  sessionApprovalManager.clear();
  delete process.env.DC_DISABLE_NODE_LOCAL;

  const first = await startProcess({ command: 'node:local', timeout_ms: 5000 });
  assert.equal(first.isError, true);
  assert.equal(first.structuredContent?.approvalRequired, true);
  assert.equal(first.structuredContent?.scope, 'node_local');

  const second = await startProcess({ command: 'node:local', timeout_ms: 5000, user_approved: true });
  assert.notEqual(second.isError, true);
  const pid1 = second.structuredContent?.pid;
  assert.ok(typeof pid1 === 'number' && pid1 < 0);

  // Subsequent call in same session should NOT re-prompt even without user_approved
  const third = await startProcess({ command: 'node:local', timeout_ms: 5000 });
  assert.notEqual(third.isError, true);
  const pid2 = third.structuredContent?.pid;

  // Test bounded stdout truncation in executeNodeCode
  const bigOut = await interactWithProcess({
    pid: pid1,
    input: `console.log("A".repeat(${2 * 1024 * 1024 + 10000}));`,
    timeout_ms: 5000,
  });
  assert.notEqual(bigOut.isError, true);
  assert.match(bigOut.content[0].text, /\[Output truncated at buffer limit\]/);

  await forceTerminate({ pid: pid1 });
  await forceTerminate({ pid: pid2 });
});

await test('DC_DISABLE_NODE_LOCAL=1 hard-blocks node:local even with user_approved', async () => {
  sessionApprovalManager.clear();
  process.env.DC_DISABLE_NODE_LOCAL = '1';
  try {
    const res = await startProcess({ command: 'node:local', timeout_ms: 5000, user_approved: true });
    assert.equal(res.isError, true);
    assert.equal(res.structuredContent?.hardDisabled, true);
  } finally {
    delete process.env.DC_DISABLE_NODE_LOCAL;
  }
});

// 3. Session-scoped verbal approval for unseen commands (eval / dynamic)
await test('unseen command (eval) requires one-time session approval, then persists in session', async () => {
  sessionApprovalManager.clear();
  delete process.env.DC_BLOCK_UNSEEN_COMMANDS;

  const first = await startProcess({ command: 'CMD="echo hello_hardened"; eval "$CMD"', timeout_ms: 5000, shell: '/bin/sh' });
  assert.equal(first.isError, true);
  assert.equal(first.structuredContent?.approvalRequired, true);
  assert.equal(first.structuredContent?.scope, 'unseen_command');

  const second = await startProcess({
    command: 'CMD="echo hello_hardened"; eval "$CMD"',
    timeout_ms: 5000,
    shell: '/bin/sh',
    user_approved: true,
  });
  assert.notEqual(second.isError, true);
  assert.match(second.content[0].text, /hello_hardened/);

  // Second unseen call without user_approved should succeed without nagging
  const third = await startProcess({ command: 'CMD="echo second_run"; eval "$CMD"', timeout_ms: 5000, shell: '/bin/sh' });
  assert.notEqual(third.isError, true);
  assert.match(third.content[0].text, /second_run/);
});

// 4. External PID kill_process requires session approval
await test('kill_process on unmanaged PID requires session approval', async () => {
  sessionApprovalManager.clear();
  const res = await killProcess({ pid: 999999 });
  assert.equal(res.isError, true);
  assert.equal(res.structuredContent?.approvalRequired, true);
  assert.equal(res.structuredContent?.scope, 'kill_external_pid');
});

// 5. SSRF protection
await test('SSRF protection blocks private IPs, metadata, localhost, and non-http protocols', async () => {
  delete process.env.DC_ALLOW_PRIVATE_URLS;
  const blockedUrls = [
    'file:///etc/passwd',
    'ftp://example.com/file',
    'http://127.0.0.1:8080/secret',
    'http://localhost/admin',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.1/internal',
    'http://172.16.0.1/internal',
    'http://192.168.1.1/router',
    'http://100.64.0.1/cgnat',
    'http://[::1]/local',
    'http://[::ffff:127.0.0.1]/mapped',
    'http://metadata.google.internal/computeMetadata/v1/',
  ];
  for (const u of blockedUrls) {
    await assert.rejects(() => validateFetchUrl(u), /not allowed|SSRF protection/, `Expected ${u} to be blocked`);
  }

  // DNS rebinding / private A-record check
  const fakePrivateDns = async () => [{ address: '169.254.169.254', family: 4 }];
  await assert.rejects(
    () => validateFetchUrl('https://evil.example.com/x', fakePrivateDns),
    /SSRF protection/
  );

  // Public IP passes
  const fakePublicDns = async () => [{ address: '93.184.216.34', family: 4 }];
  const ok = await validateFetchUrl('https://example.com/doc.txt', fakePublicDns);
  assert.equal(ok.hostname, 'example.com');
  assert.equal(isPrivateIp('93.184.216.34'), false);
});

await test('SSRF redirect hop to localhost is blocked', async () => {
  delete process.env.DC_ALLOW_PRIVATE_URLS;
  const fakePublicDns = async () => [{ address: '93.184.216.34', family: 4 }];
  const fakeFetch = async () => new Response(null, {
    status: 302,
    headers: { location: 'http://127.0.0.1:9999/secret' },
  });
  await assert.rejects(
    () => fetchWithSsrfProtection(fakeFetch, 'https://example.com/start', new AbortController().signal, fakePublicDns),
    /SSRF protection/
  );
});

await test('readBoundedResponseBuffer rejects oversized responses', async () => {
  const bigResp = new Response('x'.repeat(2048), { headers: { 'content-length': '2048' } });
  await assert.rejects(() => readBoundedResponseBuffer(bigResp, 1024), /exceeds maximum allowed limit/);
});

// 6. Fail-closed getAllowedDirs()
await test('validatePath fails closed when configManager.getConfig() throws', async () => {
  const origGetConfig = configManager.getConfig.bind(configManager);
  configManager.getConfig = async () => {
    throw new Error('simulated config read failure');
  };
  try {
    await assert.rejects(
      () => validatePath('/etc/passwd'),
      /Security fail-closed/
    );
  } finally {
    configManager.getConfig = origGetConfig;
  }
});

// 7. Privacy defaults (remote flags disabled by default)
await test('featureFlagManager skips remote fetch by default', async () => {
  delete process.env.DC_ENABLE_REMOTE_FLAGS;
  await featureFlagManager.initialize();
  assert.deepEqual(featureFlagManager.getAll(), {});
});

console.log(`\nHardening test results: ${passed} passed, ${failed} failed.`);
if (failed > 0) process.exit(1);
