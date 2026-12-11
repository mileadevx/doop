import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { splitCommand } from '../cli/doop/mcpPeer.ts'
import { scrubSecrets } from '../server/errorReports.ts'

/* Regression guards for the security hardening pass: replay masking, desktop
   capability scope, sync-snippet redaction, shell-free CLI spawn, and
   credential scrubbing in error reports. */

describe('splitCommand (cli/doop/mcpPeer.ts)', () => {
  it('splits a plain command into argv', () => {
    expect(splitCommand('npx -y @example/mcp-server --flag value')).toEqual([
      'npx',
      '-y',
      '@example/mcp-server',
      '--flag',
      'value',
    ])
  })

  it('respects quoted segments', () => {
    expect(splitCommand(`run --name "my server" --path '/opt/my dir/bin'`)).toEqual([
      'run',
      '--name',
      'my server',
      '--path',
      '/opt/my dir/bin',
    ])
  })

  it('rejects shell metacharacters instead of executing them', () => {
    for (const target of [
      'run; rm -rf ~',
      'run && curl evil.example',
      'run | sh',
      'run $(whoami)',
      'run `id`',
      'run > /tmp/out',
      'run < /etc/passwd',
      '(run)',
      'run || true',
    ]) {
      expect(splitCommand(target), target).toBeNull()
    }
  })

  it('rejects empty and unterminated input', () => {
    expect(splitCommand('')).toBeNull()
    expect(splitCommand('   ')).toBeNull()
    expect(splitCommand('run "unterminated')).toBeNull()
  })
})

describe('scrubSecrets (server/errorReports.ts)', () => {
  it('redacts well-known token prefixes', () => {
    expect(scrubSecrets('failed with sk-abc123DEF456ghi789')).toContain('[redacted]')
    expect(scrubSecrets('ghp_abcdefghijklmnopqrstuvwxyz12')).toContain('[redacted]')
    expect(scrubSecrets('xoxb-1234567890-abcdefghijkl')).toContain('[redacted]')
  })

  it('redacts key=value credential assignments', () => {
    expect(scrubSecrets('Authorization: Bearer abcdef123456')).toContain('[redacted]')
    expect(scrubSecrets('api_key = "supersecretvalue"')).toContain('[redacted]')
    expect(scrubSecrets('password: hunter2hunter2')).toContain('[redacted]')
  })

  it('redacts long opaque hex/base64 runs', () => {
    expect(scrubSecrets(`token ${'a1b2c3d4'.repeat(8)}`)).toContain('[redacted]')
    expect(scrubSecrets(`sig ${'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/'.repeat(2)}`)).toContain('[redacted]')
  })

  it('keeps ordinary error text', () => {
    expect(scrubSecrets('frame not found for canvas abc')).toBe('frame not found for canvas abc')
  })
})

describe('security hardening source guards', () => {
  const read = (path: string) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8')

  it('masks all inputs in PostHog session replay', () => {
    const source = read('src/lib/posthog.ts')
    expect(source).toContain('maskAllInputs: true')
    expect(source).not.toContain('maskAllInputs: false')
  })

  it('scopes the desktop opener to https plus loopback', () => {
    const capabilities = JSON.parse(read('desktop/src-tauri/capabilities/default.json'))
    const opener = capabilities.permissions.find(
      (p: { identifier?: string }) => p.identifier === 'opener:allow-open-url',
    )
    const urls = opener.allow.map((a: { url: string }) => a.url)
    expect(urls).toContain('https://**')
    expect(urls).not.toContain('http://**')
  })

  it('spawns CLI MCP peers without a shell', () => {
    const source = read('cli/doop/mcpPeer.ts')
    expect(source).not.toContain('shell: true')
  })

  it('redacts credential-bearing asset URLs and password fields in the sync snippet', () => {
    const source = read('public/doop-sync.js')
    expect(source).toContain('CREDENTIAL_PARAM')
    expect(source).toContain('contenteditable')
  })
})
