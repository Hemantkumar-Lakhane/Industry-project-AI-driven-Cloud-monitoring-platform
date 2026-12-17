// Centralized environment-aware API configuration
const isBrowser = typeof window !== 'undefined';
const isLocal = isBrowser && (
  window.location.hostname === 'localhost' ||
  window.location.hostname === '127.0.0.1' ||
  window.location.hostname === '0.0.0.0'
);

export const LAMBDA_API_URL = 'https://yjgrkgtghhynpb2kh3xtgjh7km0vdnsu.lambda-url.ap-southeast-2.on.aws/api';

// On CloudFront or any deployed cloud domain, ALWAYS connect to the live AWS Lambda backend.
// On localhost, default to the local backend (http://localhost:8000/api) so local changes
// work immediately, unless VITE_USE_LAMBDA === 'true'.
export const API_URL = isLocal
  ? (import.meta.env.VITE_USE_LAMBDA === 'true'
      ? LAMBDA_API_URL
      : 'http://localhost:8000/api')
  : (import.meta.env.VITE_API_URL ||
      (isBrowser && window.location.hostname.endsWith('cloudfront.net')
        ? '/api'
        : LAMBDA_API_URL));

export const WS_URL = API_URL.startsWith('/')
  ? `${isBrowser && window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${isBrowser ? window.location.host : 'localhost:8000'}/ws/events`
  : API_URL.replace(/^http/, 'ws').replace(/\/api\/?$/, '') + '/ws/events';

// AWS Lambda Function URLs only support HTTP/1.1 (no persistent WebSockets).
// WebSockets are supported on localhost and CloudFront/ALB ECS deployments.
export const IS_LAMBDA = API_URL.includes('lambda-url');
export const WS_SUPPORTED = !IS_LAMBDA && (WS_URL.startsWith('ws://') || WS_URL.startsWith('wss://'));


