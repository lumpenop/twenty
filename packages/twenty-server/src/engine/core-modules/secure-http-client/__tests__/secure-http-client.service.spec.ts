import { createServer, type IncomingHttpHeaders, type Server } from 'http';
import { type AddressInfo } from 'net';

import { Test } from '@nestjs/testing';

import { MetricsService } from 'src/engine/core-modules/metrics/metrics.service';
import { SecureHttpClientService } from 'src/engine/core-modules/secure-http-client/secure-http-client.service';
import { TwentyConfigService } from 'src/engine/core-modules/twenty-config/twenty-config.service';

const buildService = async ({
  isSafeModeEnabled,
  allowedInternalHosts,
}: {
  isSafeModeEnabled: boolean;
  allowedInternalHosts: string[];
}): Promise<SecureHttpClientService> => {
  const moduleRef = await Test.createTestingModule({
    providers: [
      SecureHttpClientService,
      {
        provide: MetricsService,
        useValue: {
          getMeter: () => ({ createCounter: () => ({ add: jest.fn() }) }),
        },
      },
      {
        provide: TwentyConfigService,
        useValue: {
          get: (key: string) =>
            key === 'OUTBOUND_HTTP_SAFE_MODE_ENABLED'
              ? isSafeModeEnabled
              : allowedInternalHosts,
        },
      },
    ],
  }).compile();

  return moduleRef.get(SecureHttpClientService);
};

describe('SecureHttpClientService', () => {
  it('keeps the SSRF-safe agents for public-only clients when safe mode is disabled', async () => {
    const service = await buildService({
      isSafeModeEnabled: false,
      allowedInternalHosts: [],
    });

    expect(service.getHttpClient().defaults.httpsAgent).toBeUndefined();

    const publicOnlyClient = service.getHttpClient({
      shouldRestrictToPublicHosts: true,
    });

    expect(publicOnlyClient.defaults.httpAgent).toBeDefined();
    expect(publicOnlyClient.defaults.httpsAgent).toBeDefined();
  });

  it('keeps the SSRF-safe agents for public-only clients when every internal host is allowed', async () => {
    const service = await buildService({
      isSafeModeEnabled: true,
      allowedInternalHosts: ['*'],
    });

    expect(service.getHttpClient().defaults.httpsAgent).toBeUndefined();
    expect(
      service.getHttpClient({ shouldRestrictToPublicHosts: true }).defaults
        .httpsAgent,
    ).toBeDefined();
  });

  describe('fetch wrappers', () => {
    let server: Server;
    let baseUrl: string;
    let receivedHeaders: IncomingHttpHeaders[];

    beforeAll(async () => {
      server = createServer((request, response) => {
        receivedHeaders.push(request.headers);
        request.resume();
        request.on('end', () => response.end('{}'));
      });
      await new Promise<void>((resolve) =>
        server.listen(0, '127.0.0.1', resolve),
      );
      baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    });

    afterAll(async () => {
      await new Promise((resolve) => server.close(resolve));
    });

    beforeEach(() => {
      receivedHeaders = [];
    });

    const sendRequests = async (
      fetchFn: (url: string, init?: RequestInit) => Promise<Response>,
    ) => {
      await fetchFn(`${baseUrl}/.well-known/oauth-authorization-server`);
      await fetchFn(`${baseUrl}/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      await fetchFn(`${baseUrl}/token`, { method: 'POST', body: 'a=b' });

      return receivedHeaders.map((headers) => headers['content-type']);
    };

    it('createFetchLike sends a Content-Type only when there is a body or the caller set one', async () => {
      const service = await buildService({
        isSafeModeEnabled: false,
        allowedInternalHosts: [],
      });
      const fetchLike = service.createFetchLike({
        context: { workspaceId: 'workspace-id', source: 'connection-provider' },
        timeoutMs: 5_000,
      });

      expect(
        await sendRequests((url, init) => fetchLike(new URL(url), init)),
      ).toEqual([undefined, 'application/json', 'text/plain;charset=UTF-8']);
    });

    it('createSsrfSafeFetch sends a Content-Type only when there is a body or the caller set one', async () => {
      const service = await buildService({
        isSafeModeEnabled: true,
        allowedInternalHosts: ['127.0.0.1'],
      });

      expect(await sendRequests(service.createSsrfSafeFetch())).toEqual([
        undefined,
        'application/json',
        'text/plain;charset=UTF-8',
      ]);
    });
  });
});
