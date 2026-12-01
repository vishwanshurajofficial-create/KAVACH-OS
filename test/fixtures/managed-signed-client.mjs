import { createIPCClient } from '../../src/ipc/ipc-server.js';

const params = JSON.parse(process.env.KAVACH_TEST_PARAMS || '{}');
const client = createIPCClient({
  socketPath: process.env.KAVACH_IPC_SOCKET,
  managed: true,
  publicKey: process.env.KAVACH_CORE_PUBLIC_KEY,
  connectionTimeout: 5000,
});

try {
  await client.connect();
  const result = await client.request(process.env.KAVACH_TEST_METHOD, params);
  process.stdout.write(JSON.stringify({ ok: true, result }));
} catch (err) {
  process.stdout.write(JSON.stringify({ ok: false, error: err.message }));
} finally {
  client.close();
}
