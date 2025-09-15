FROM node:18-alpine

# Install system dependencies
RUN apk add --no-cache \
    postgresql-client \
    git \
    curl \
    bash \
    openssh-client

# Create app directory
WORKDIR /app

# Copy package files
COPY package*.json ./

# Install Node.js dependencies
RUN npm ci --only=production && npm cache clean --force

# Create necessary directories
RUN mkdir -p /app/data /app/exports /app/logs /app/database/backups

# Copy application code
COPY . .

# Create non-root user
RUN addgroup -g 1001 -S dolon && \
    adduser -S dolon -u 1001

# Set permissions
RUN chown -R dolon:dolon /app

# Switch to non-root user
USER dolon

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:3000/api/health || exit 1

# Expose port
EXPOSE 3000

# Default command
CMD ["npm", "start"]