#!/usr/bin/env node
'use strict';

// Offline only: the operator must stop every writer to this private volume.
// The backup helper publishes a validated snapshot before changing the issuer.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const Database = require('better-sqlite3');

function canonicalOrigin(value, httpsOnly) {
    const url = new URL(value);
    if (value !== url.origin || !['http:', 'https:'].includes(url.protocol) ||
        (httpsOnly && url.protocol !== 'https:')) {
        throw new Error('Expected a canonical origin; the new origin must use HTTPS.');
    }
    return value;
}

function main() {
    if (process.argv.length !== 5 || process.argv[2] !== '--offline') {
        throw new Error('Usage: migrate-public-origin.cjs --offline OLD_ORIGIN NEW_HTTPS_ORIGIN');
    }
    const oldOrigin = canonicalOrigin(process.argv[3], false);
    const newOrigin = canonicalOrigin(process.argv[4], true);
    if (oldOrigin === newOrigin) throw new Error('Origin is unchanged.');
    const raw = process.env.DATABASE_PATH;
    if (!raw || !path.isAbsolute(raw) || path.basename(raw) !== 'mcp_worker.sqlite') {
        throw new Error('DATABASE_PATH must explicitly select the canonical database.');
    }
    const directory = path.dirname(raw);
    const info = fs.lstatSync(directory);
    const file = fs.lstatSync(raw);
    if (!info.isDirectory() || (info.mode & 0o077) !== 0 || fs.realpathSync(directory) !== directory ||
        !file.isFile() || file.nlink !== 1 || (file.mode & 0o077) !== 0 || fs.realpathSync(raw) !== raw) {
        throw new Error('Private canonical database required.');
    }
    const db = new Database(raw, { fileMustExist: true });
    try {
        const readOrigin = db.prepare("SELECT value FROM system_settings WHERE key='mcp.public_base_url'");
        if (readOrigin.get()?.value !== oldOrigin) throw new Error('Persisted origin differs from expected origin.');
        const backup = spawnSync(process.execPath, [path.join(__dirname, 'backup-db.js')], {
            env: process.env, stdio: 'inherit',
        });
        if (backup.error || backup.status !== 0) throw new Error('Verified backup failed; origin unchanged.');
        db.transaction(() => {
            if (db.pragma('integrity_check', { simple: true }) !== 'ok' ||
                db.pragma('foreign_key_check').length !== 0) throw new Error('SQLite validation failed.');
            const updated = db.prepare("UPDATE system_settings SET value=?, updated_at=? WHERE key='mcp.public_base_url' AND value=?")
                .run(newOrigin, new Date().toISOString(), oldOrigin);
            if (updated.changes !== 1) throw new Error('Origin changed concurrently; refusing update.');
        }).immediate();
    } finally {
        db.close();
    }
    console.log('Persisted origin migrated. Review and update matching private ENV before restarting; reauthorize OAuth clients.');
}

try { main(); }
catch (error) {
    console.error('Origin migration refused: ' + error.message);
    process.exitCode = 1;
}
