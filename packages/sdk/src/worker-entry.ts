import { serveWorker } from "./worker.js";

// The module a page loads as a module Web Worker: it answers a PrivacyWorker's scans and proofs (see worker.ts).
serveWorker();
