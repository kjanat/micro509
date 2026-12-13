import { once } from 'node:events';
import { readdirSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';

const HOST = '127.0.0.1';

/** @type {Record<string, string>} */
const MIME_TYPES = {
	'.css': 'text/css; charset=utf-8',
	'.html': 'text/html; charset=utf-8',
	'.ico': 'image/x-icon',
	'.jpeg': 'image/jpeg',
	'.jpg': 'image/jpeg',
	'.js': 'text/javascript; charset=utf-8',
	'.json': 'application/json; charset=utf-8',
	'.map': 'application/json; charset=utf-8',
	'.mjs': 'text/javascript; charset=utf-8',
	'.png': 'image/png',
	'.svg': 'image/svg+xml',
	'.txt': 'text/plain; charset=utf-8',
	'.wasm': 'application/wasm',
	'.webmanifest': 'application/manifest+json',
	'.webp': 'image/webp',
	'.woff2': 'font/woff2',
};

/**
 * @param {string} dist
 * @returns {Map<string, string>}
 */
export function buildRoutes(dist) {
	/** @type {Map<string, string>} */
	const files = new Map();

	/** @param {string} directory */
	function walk(directory) {
		for (const entry of readdirSync(directory, { withFileTypes: true })) {
			const file = path.join(directory, entry.name);

			if (entry.isDirectory()) {
				walk(file);
				continue;
			}

			const relative = path.relative(dist, file).split(path.sep).join('/');
			files.set(`/${relative}`, file);
		}
	}

	walk(dist);

	const routes = new Map(files);

	for (const [route, file] of files) {
		if (route.endsWith('/index.html')) {
			routes.set(route.slice(0, -'index.html'.length), file);
			routes.set(route.slice(0, -'/index.html'.length) || '/', file);
		}

		if (route.endsWith('.html')) {
			const extensionless = route.slice(0, -'.html'.length);
			if (!routes.has(extensionless)) routes.set(extensionless, file);
		}
	}

	return routes;
}

/**
 * crypto.subtle requires a secure context; loopback addresses qualify.
 *
 * @param {Map<string, string>} routes
 */
export async function startServer(routes) {
	const server = createServer((request, response) => {
		let route;

		try {
			route = decodeURIComponent(new URL(request.url ?? '/', `http://${HOST}`).pathname);
		} catch {
			response.writeHead(400).end('bad request');
			return;
		}

		const file = routes.get(route);

		if (file === undefined) {
			response.writeHead(404).end('not found');
			return;
		}

		response.writeHead(200, {
			'content-type': MIME_TYPES[path.extname(file)] ?? 'application/octet-stream',
		});
		response.end(readFileSync(file));
	});

	server.listen(0, HOST);
	await once(server, 'listening');

	const address = server.address();

	if (address === null || typeof address === 'string') {
		throw new Error('[live-examples] server started without a TCP port');
	}

	return {
		server,
		baseUrl: `http://${HOST}:${address.port}`,
	};
}

/**
 * @param {import('node:http').Server} server
 */
export async function closeServer(server) {
	if (!server.listening) return;

	await new Promise((resolve, reject) => {
		server.close((error) => {
			if (error) reject(error);
			else resolve(undefined);
		});
	});
}
