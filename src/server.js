const express = require('express');
const helmet = require('helmet');
const { createDatabase } = require('./db/database');
const { createRepositories } = require('./db/repositories');
const { createScanService } = require('./services/scan-service');
const { createScanRouter, createApiErrorHandler } = require('./routes/scan-routes');

const port = process.env.PORT || 3000;

function createApp({ scanService, repositories } = {}) {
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
    app.use('/api/scans', createScanRouter({ scanService, repositories }));
  }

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
  const db = createDatabase();
  const repositories = createRepositories(db);
  const scanService = createScanService({ repositories });
  const productionApp = createApp({ scanService, repositories });

  productionApp.listen(port, () => {
    console.log(`SecureTrace server listening on port ${port}`);
  });
}

module.exports = app;
