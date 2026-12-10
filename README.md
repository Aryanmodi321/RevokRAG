# RevokRAG frontend
Run: `npm install && npm run dev`. With no `VITE_API_URL` it runs a stateful sample mode (start a run to see progress, 409, unsupported and infrastructure-failure results). Live API: copy .env.example to .env and set VITE_API_URL.
Endpoints and types are PROPOSED (src/services/api.ts, src/types). Match them to the backend, which must allow CORS and return only sanitized data.
