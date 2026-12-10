import { createService } from './server.js';

const port = Number(process.env.PORT ?? 8787);
const service = createService({ privateKey: process.env.SERVICE_KEY });
service.server.listen(port, () => {
  console.log(`ucan-varsig demo service on http://127.0.0.1:${port}`);
  console.log('service did:', service.serviceDid);
  console.log('POST /invoke  { "chain": [...], "invocation": {...} }');
  console.log('GET  /receipts');
});
