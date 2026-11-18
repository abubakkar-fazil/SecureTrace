const express = require('express');
const helmet = require('helmet');
const path = require('node:path');
const { createDatabase } = require('./db/database');
const { createRepositories } = require('./db/repositories');
const { createScanService } = require('./services/scan-service');
const { createScanRouter, createApiErrorHandler } = require('./routes/scan-routes');
const { createScanner } = require('./scanner/scanner');
const { createScanLimiter } = require('./middleware/scan-limiter');
const { loadConfig } = require('./config');

function createApp({ scanService, repositories, scanLimiter } = {}) {
  const app = express();

  // Add common security-related HTTP headers and bound JSON parsing.
  app.use(helmet());
  app.use(express.json({ limit: '16kb' }));

  app.get('/api/health', (request, response) => {
    response.json({
      status: 'healthy',
      application: 'SecureTrace',
    });
  });

  if (scanService && repositories) {
    app.use('/api/scans', createScanRouter({ scanService, repositories, scanLimiter }));
  }

  // Serve the dashboard after API routes so it cannot shadow backend endpoints.
  const publicDirectory = path.join(__dirname, '..', 'public');
  app.use(express.static(publicDirectory));

  // Keep unknown API and page routes predictable for clients.
  app.use((request, response) => {
    response.status(404).json({
      error: 'Not Found',
      message: 'The requested route was not found.',
    });
  });

  app.use(createApiErrorHandler());
  return app;
}

// Imports expose a testable app without opening a production database or listening.
const app = createApp();
app.createApp = createApp;

if (require.main === module) {
  const config = loadConfig();
  const db = createDatabase();
  const repositories = createRepositories(db);
  const scanService = createScanService({
    repositories,
    scanner: createScanner({ scanDeadlineMs: config.scanDeadlineMs }),
  });
  const scanLimiter = createScanLimiter({
    requestLimit: config.scanRequestLimit,
    windowMs: config.scanRequestWindowMs,
    maxConcurrentScans: config.maxConcurrentScans,
  });
  const productionApp = createApp({ scanService, repositories, scanLimiter });

  productionApp.listen(config.port, () => {
    console.log(`SecureTrace server listening on port ${config.port}`);
  });
}

module.exports = app;
