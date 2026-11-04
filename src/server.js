const express = require('express');
const helmet = require('helmet');

const app = express();
const port = process.env.PORT || 3000;

// Add common security-related HTTP headers to responses.
app.use(helmet());

app.get('/api/health', (request, response) => {
  response.json({
    status: 'healthy',
    application: 'SecureTrace',
  });
});

// Keep unknown API and page routes predictable for clients.
app.use((request, response) => {
  response.status(404).json({
    error: 'Not Found',
    message: 'The requested route was not found.',
  });
});

if (require.main === module) {
  app.listen(port, () => {
    console.log(`SecureTrace server listening on port ${port}`);
  });
}

module.exports = app;
