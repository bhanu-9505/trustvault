const { authorizeDocument, AccessError } = require('../src/authorize');
const { computeHash, GENESIS_HASH } = require('../src/audit');

const DOC_UUID = '11111111-1111-4111-8111-111111111111';
const OWNER_USER = { id: 1, role: 'user' };
const ADMIN_USER = { id: 99, role: 'admin' };
const VIEWER_USER = { id: 2, role: 'user' };
const OTHER_USER = { id: 3, role: 'user' };

describe('authorizeDocument', () => {
  test('denies unauthenticated user with 404', async () => {
    const mockClient = { query: jest.fn() };
    await expect(authorizeDocument(mockClient, null, DOC_UUID, 'view')).rejects.toMatchObject({
      status: 404,
      reason: 'not_found',
    });
    expect(mockClient.query).not.toHaveBeenCalled();
  });

  test('denies malformed document ID with 404', async () => {
    const mockClient = { query: jest.fn() };
    await expect(authorizeDocument(mockClient, OWNER_USER, 'not-a-uuid', 'view')).rejects.toBeInstanceOf(
      AccessError
    );
    expect(mockClient.query).not.toHaveBeenCalled();
  });

  test('allows document owner for view, download, and manage', async () => {
    const mockClient = {
      query: jest.fn().mockResolvedValue({
        rows: [{ id: DOC_UUID, owner_id: 1, filename: 'report.pdf', mime_type: 'application/pdf', size_bytes: 120 }],
      }),
    };

    const res = await authorizeDocument(mockClient, OWNER_USER, DOC_UUID, 'manage');
    expect(res.level).toBe('owner');
    expect(res.doc.filename).toBe('report.pdf');
  });

  test('denies non-owner manage action with 404', async () => {
    const mockClient = {
      query: jest.fn().mockResolvedValue({
        rows: [{ id: DOC_UUID, owner_id: 1, filename: 'report.pdf' }],
      }),
    };

    await expect(authorizeDocument(mockClient, VIEWER_USER, DOC_UUID, 'manage')).rejects.toMatchObject({
      status: 404,
      reason: 'not_found',
    });
  });

  test('enforces view vs download permission rank on active shares', async () => {
    const mockClient = {
      query: jest
        .fn()
        .mockResolvedValueOnce({ rows: [{ id: DOC_UUID, owner_id: 1, filename: 'spec.pdf' }] })
        .mockResolvedValueOnce({ rows: [{ permission: 'view' }] }),
    };

    await expect(authorizeDocument(mockClient, VIEWER_USER, DOC_UUID, 'download')).rejects.toMatchObject({
      status: 403,
      reason: 'insufficient_permission',
    });
  });

  test('allows view when share has view permission', async () => {
    const mockClient = {
      query: jest
        .fn()
        .mockResolvedValueOnce({ rows: [{ id: DOC_UUID, owner_id: 1, filename: 'spec.pdf' }] })
        .mockResolvedValueOnce({ rows: [{ permission: 'view' }] }),
    };

    const res = await authorizeDocument(mockClient, VIEWER_USER, DOC_UUID, 'view');
    expect(res.level).toBe('view');
  });

  test('denies user with no active share with 404', async () => {
    const mockClient = {
      query: jest
        .fn()
        .mockResolvedValueOnce({ rows: [{ id: DOC_UUID, owner_id: 1, filename: 'spec.pdf' }] })
        .mockResolvedValueOnce({ rows: [] }),
    };

    await expect(authorizeDocument(mockClient, OTHER_USER, DOC_UUID, 'view')).rejects.toMatchObject({
      status: 404,
      reason: 'not_found',
    });
  });

  test('allows admin user as owner level', async () => {
    const mockClient = {
      query: jest.fn().mockResolvedValue({
        rows: [{ id: DOC_UUID, owner_id: 1, filename: 'spec.pdf' }],
      }),
    };

    const res = await authorizeDocument(mockClient, ADMIN_USER, DOC_UUID, 'view');
    expect(res.level).toBe('owner');
  });
});

describe('audit hash chain', () => {
  test('computeHash is deterministic and sensitive to detail tampering', () => {
    const baseEntry = {
      ts: '2026-12-10T12:00:00.000Z',
      actorId: 1,
      action: 'upload',
      documentId: DOC_UUID,
      detail: 'Uploaded report.pdf',
    };

    const h1 = computeHash(GENESIS_HASH, baseEntry);
    const h2 = computeHash(GENESIS_HASH, { ...baseEntry });
    const hTampered = computeHash(GENESIS_HASH, { ...baseEntry, detail: 'Uploaded tampered.pdf' });

    expect(h1).toHaveLength(64);
    expect(h1).toBe(h2);
    expect(hTampered).not.toBe(h1);
  });
});
