// Capture public contracts from a disposable, exact Node baseline checkout.
// Run inside the Node development container, never on a live database.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

async function capture() {
    const root = process.cwd();
    const helper = require(path.join(root, 'dist/tests/helper.js'));
    const fixture = helper.setupEnv('v4_parity');
    let server;
    try {
        helper.initDb();
        const app = require(path.join(root, 'dist/src/app.js'));
        server = app.listen(0, '127.0.0.1');
        await new Promise((resolve, reject) => {
            server.once('listening', resolve);
            server.once('error', reject);
        });
        const baseUrl = 'http://127.0.0.1:' + server.address().port;
        const issued = await helper.issueToken();
        const headers = {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            authorization: 'Bearer ' + issued.token.access_token,
        };
        const list = await fetch(baseUrl + '/mcp', {
            method: 'POST',
            headers,
            body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/list', params: {}}),
        });
        assert.equal(list.status, 200);
        const reply = await helper.parseMcpResponse(list);
        assert.equal(reply.result.tools.length, 15);
        const {TOOLS} = require(path.join(root, 'dist/src/mcp/toolRegistry.js'));
        const tools = reply.result.tools.map(tool => {
            const definition = TOOLS.find(entry => entry.name === tool.name);
            assert.ok(definition);
            return {...tool, requiredScope: definition.requiredScope};
        });

        const probes = [];
        const paths = ['/healthz', '/readyz', '/missing-v4-fixture', '/api/ui/state',
            '/api/passkeys/config', '/.well-known/oauth-protected-resource/mcp',
            '/.well-known/oauth-authorization-server', '/mcp', '/admin', '/account'];
        for (const route of paths) {
            const response = await fetch(baseUrl + route, {redirect: 'manual'});
            const type = response.headers.get('content-type') || '';
            let body = null;
            if (type.includes('application/json')) {
                body = await response.json();
            } else {
                await response.text();
            }
            // Keep only stable public fields, not cookies, secrets or dynamic URLs.
            const bodyKeys = body && typeof body === 'object' ? Object.keys(body).sort() : [];
            const expected = {route, method: 'GET', status: response.status,
                contentType: type.split(';')[0], bodyKeys};
            if (body && typeof body.code === 'string') expected.code = body.code;
            if (body && typeof body.ready === 'boolean') expected.ready = body.ready;
            probes.push(expected);
        }

        const {getDb} = require(path.join(root, 'dist/src/db/connection.js'));
        const db = getDb();
        const schema = db.prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY type,name").all();
        const output = {baseline: '702d72bf369e47dfff446fc90a141e0ef2c763da',
            tools, probes, schema};
        fs.writeFileSync('/output/baseline-contracts.json', JSON.stringify(output, null, 4) + '\n', {flag: 'wx'});
        console.log('Captured', tools.length, 'tools,', probes.length, 'HTTP probes,', schema.length, 'schema objects');
    } finally {
        if (server) {
            server.closeAllConnections();
            await new Promise(resolve => server.close(resolve));
        }
        helper.cleanup(fixture.dir);
    }
}
capture().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
});
