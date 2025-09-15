/**
 * API Usage Monitoring and Rate Limiting for Production Threat Intelligence
 * 
 * CRITICAL: Prevents API quota exhaustion and tracks usage patterns
 * Logs errors when APIs hit rate limits or quotas are exceeded
 */

const winston = require('winston');
const fs = require('fs').promises;
const path = require('path');

class APIMonitor {
  constructor() {
    this.usageFile = path.join(__dirname, '../../data/api-usage.json');
    this.alertsFile = path.join(__dirname, '../../data/api-alerts.json');
    
    // Production API rate limits (conservative estimates)
    this.limits = {
      virustotal: {
        requests_per_minute: 1000,
        requests_per_day: 16000,
        requests_per_month: 500000,
        cost_per_request: 0.03 // $15k/500k = $0.03 per request
      },
      urlvoid: {
        requests_per_day: 833, // 25k/month / 30 days
        requests_per_month: 25000,
        cost_per_month: 49.95
      },
      otx: {
        requests_per_hour: 10000,
        requests_per_day: 100000, // Conservative
        requests_per_month: 3000000, // Free but reasonable use
        cost_per_request: 0
      },
      xforce: {
        requests_per_day: 33, // 1k/month free tier
        requests_per_month: 1000,
        cost_per_request: 0 // Free tier
      },
      hybrid: {
        requests_per_hour: 200,
        requests_per_day: 4800,
        requests_per_month: 144000,
        cost_per_request: 0 // Free tier
      },
      ransomwarelive: {
        requests_per_hour: 100,
        requests_per_day: 2400,
        requests_per_month: 72000,
        cost_per_request: 0 // Free
      }
    };

    this.usage = {};
    this.alerts = [];
    
    this.logger = winston.createLogger({
      level: 'info',
      format: winston.format.combine(
        winston.format.timestamp(),
        winston.format.json()
      ),
      transports: [
        new winston.transports.File({ 
          filename: 'logs/api-usage.log',
          level: 'info'
        }),
        new winston.transports.File({ 
          filename: 'logs/api-errors.log',
          level: 'error'
        })
      ]
    });

    this.loadUsageData();
    
    // Auto-save usage data every 5 minutes
    setInterval(() => this.saveUsageData(), 5 * 60 * 1000);
  }

  async loadUsageData() {
    try {
      const data = await fs.readFile(this.usageFile, 'utf8');
      this.usage = JSON.parse(data);
    } catch (error) {
      // File doesn't exist or is corrupted, start fresh
      this.usage = this.initializeUsageStructure();
      await this.saveUsageData();
    }
  }

  async saveUsageData() {
    try {
      await fs.writeFile(this.usageFile, JSON.stringify(this.usage, null, 2));
    } catch (error) {
      this.logger.error('Failed to save usage data', { error: error.message });
    }
  }

  initializeUsageStructure() {
    const now = new Date();
    const structure = {};
    
    Object.keys(this.limits).forEach(api => {
      structure[api] = {
        minute: { count: 0, timestamp: now.toISOString() },
        hour: { count: 0, timestamp: now.toISOString() },
        day: { count: 0, timestamp: now.toISOString() },
        month: { count: 0, timestamp: now.toISOString() },
        total_requests: 0,
        estimated_cost: 0,
        last_request: null,
        errors: {
          rate_limit: 0,
          quota_exceeded: 0,
          auth_failed: 0,
          other: 0
        }
      };
    });
    
    return structure;
  }

  /**
   * Log an API request and check rate limits
   * @param {string} api - API name (virustotal, urlvoid, etc.)
   * @param {string} endpoint - API endpoint called
   * @param {boolean} success - Whether request succeeded
   * @param {Object} error - Error object if request failed
   */
  async logRequest(api, endpoint, success = true, error = null) {
    if (!this.limits[api]) {
      this.logger.warn(`Unknown API: ${api}`);
      return;
    }

    const now = new Date();
    
    // Initialize API if not exists
    if (!this.usage[api]) {
      this.usage[api] = this.initializeUsageStructure()[api];
    }

    // Update counters
    this.updateCounters(api, now);
    
    // Log the request
    this.logger.info('API Request', {
      api,
      endpoint,
      success,
      timestamp: now.toISOString(),
      usage: {
        minute: this.usage[api].minute.count,
        hour: this.usage[api].hour.count,
        day: this.usage[api].day.count,
        month: this.usage[api].month.count
      }
    });

    // Handle errors
    if (!success && error) {
      await this.handleAPIError(api, endpoint, error);
    }

    // Check rate limits after logging
    await this.checkRateLimits(api);
    
    // Update cost estimates
    this.updateCostEstimates(api);
  }

  updateCounters(api, now) {
    const usage = this.usage[api];
    
    // Reset counters if time periods have passed
    if (this.isNewMinute(usage.minute.timestamp, now)) {
      usage.minute = { count: 1, timestamp: now.toISOString() };
    } else {
      usage.minute.count++;
    }
    
    if (this.isNewHour(usage.hour.timestamp, now)) {
      usage.hour = { count: 1, timestamp: now.toISOString() };
    } else {
      usage.hour.count++;
    }
    
    if (this.isNewDay(usage.day.timestamp, now)) {
      usage.day = { count: 1, timestamp: now.toISOString() };
    } else {
      usage.day.count++;
    }
    
    if (this.isNewMonth(usage.month.timestamp, now)) {
      usage.month = { count: 1, timestamp: now.toISOString() };
    } else {
      usage.month.count++;
    }
    
    usage.total_requests++;
    usage.last_request = now.toISOString();
  }

  async handleAPIError(api, endpoint, error) {
    const errorType = this.categorizeError(error);
    this.usage[api].errors[errorType]++;
    
    this.logger.error('API Error', {
      api,
      endpoint,
      error_type: errorType,
      error_message: error.message,
      error_status: error.status,
      timestamp: new Date().toISOString()
    });

    // Create alerts for critical errors
    if (errorType === 'rate_limit' || errorType === 'quota_exceeded') {
      await this.createAlert(api, errorType, error.message);
    }
  }

  categorizeError(error) {
    if (error.status === 429 || error.message.toLowerCase().includes('rate limit')) {
      return 'rate_limit';
    }
    if (error.message.toLowerCase().includes('quota') || error.message.toLowerCase().includes('limit exceeded')) {
      return 'quota_exceeded';
    }
    if (error.status === 401 || error.status === 403 || error.message.toLowerCase().includes('auth')) {
      return 'auth_failed';
    }
    return 'other';
  }

  async createAlert(api, type, message) {
    const alert = {
      api,
      type,
      message,
      timestamp: new Date().toISOString(),
      severity: type === 'quota_exceeded' ? 'CRITICAL' : 'HIGH',
      action_required: this.getActionRequired(api, type)
    };

    this.alerts.push(alert);
    
    // Keep only last 100 alerts
    if (this.alerts.length > 100) {
      this.alerts = this.alerts.slice(-100);
    }

    // Save alerts
    try {
      await fs.writeFile(this.alertsFile, JSON.stringify(this.alerts, null, 2));
    } catch (error) {
      this.logger.error('Failed to save alerts', { error: error.message });
    }

    // Log critical alerts
    this.logger.error(`${alert.severity} ALERT: ${api} - ${type}`, alert);
  }

  getActionRequired(api, errorType) {
    if (errorType === 'quota_exceeded') {
      return `IMMEDIATE ACTION: ${api} quota exceeded. Consider upgrading plan or reducing usage.`;
    }
    if (errorType === 'rate_limit') {
      return `Rate limited on ${api}. Implement backoff strategy and reduce request frequency.`;
    }
    return 'Review API configuration and usage patterns.';
  }

  async checkRateLimits(api) {
    const limits = this.limits[api];
    const usage = this.usage[api];
    
    // Check various time-based limits
    const checks = [
      { period: 'minute', limit: limits.requests_per_minute, current: usage.minute?.count },
      { period: 'hour', limit: limits.requests_per_hour, current: usage.hour?.count },
      { period: 'day', limit: limits.requests_per_day, current: usage.day?.count },
      { period: 'month', limit: limits.requests_per_month, current: usage.month?.count }
    ];

    for (const check of checks) {
      if (!check.limit || !check.current) continue;
      
      const percentage = (check.current / check.limit) * 100;
      
      // Alert at 80% usage
      if (percentage >= 80 && percentage < 95) {
        this.logger.warn(`API Usage Warning: ${api} ${check.period} usage at ${percentage.toFixed(1)}%`, {
          api,
          period: check.period,
          current: check.current,
          limit: check.limit,
          percentage
        });
      }
      
      // Critical alert at 95% usage  
      if (percentage >= 95) {
        await this.createAlert(api, 'approaching_limit', 
          `${api} ${check.period} usage at ${percentage.toFixed(1)}% (${check.current}/${check.limit})`);
      }
    }
  }

  updateCostEstimates(api) {
    const limits = this.limits[api];
    const usage = this.usage[api];
    
    if (limits.cost_per_request) {
      usage.estimated_cost = usage.total_requests * limits.cost_per_request;
    } else if (limits.cost_per_month) {
      // Fixed monthly cost
      usage.estimated_cost = limits.cost_per_month;
    }
  }

  // Time period helpers
  isNewMinute(lastTimestamp, now) {
    const last = new Date(lastTimestamp);
    return now.getMinutes() !== last.getMinutes() || this.isNewHour(lastTimestamp, now);
  }

  isNewHour(lastTimestamp, now) {
    const last = new Date(lastTimestamp);
    return now.getHours() !== last.getHours() || this.isNewDay(lastTimestamp, now);
  }

  isNewDay(lastTimestamp, now) {
    const last = new Date(lastTimestamp);
    return now.getDate() !== last.getDate() || this.isNewMonth(lastTimestamp, now);
  }

  isNewMonth(lastTimestamp, now) {
    const last = new Date(lastTimestamp);
    return now.getMonth() !== last.getMonth() || now.getFullYear() !== last.getFullYear();
  }

  /**
   * Get current usage summary for all APIs
   */
  getUsageSummary() {
    const summary = {
      timestamp: new Date().toISOString(),
      apis: {},
      total_estimated_cost: 0,
      alerts: this.alerts.filter(alert => {
        const alertTime = new Date(alert.timestamp);
        const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000);
        return alertTime > yesterday;
      })
    };

    Object.keys(this.limits).forEach(api => {
      if (this.usage[api]) {
        summary.apis[api] = {
          requests_today: this.usage[api].day?.count || 0,
          requests_this_month: this.usage[api].month?.count || 0,
          total_requests: this.usage[api].total_requests || 0,
          estimated_cost: this.usage[api].estimated_cost || 0,
          last_request: this.usage[api].last_request,
          error_count: Object.values(this.usage[api].errors || {}).reduce((a, b) => a + b, 0)
        };
        
        summary.total_estimated_cost += this.usage[api].estimated_cost || 0;
      }
    });

    return summary;
  }

  /**
   * Generate usage report for monitoring
   */
  generateUsageReport() {
    const summary = this.getUsageSummary();
    
    let report = '# API Usage Report\n\n';
    report += `**Generated**: ${summary.timestamp}\n`;
    report += `**Total Estimated Cost**: $${summary.total_estimated_cost.toFixed(2)}\n\n`;

    // API Usage Table
    report += '## Current Usage\n\n';
    report += '| API | Today | This Month | Total | Cost | Errors | Status |\n';
    report += '|-----|-------|------------|-------|------|--------|---------|\n';

    Object.entries(summary.apis).forEach(([api, usage]) => {
      const dayLimit = this.limits[api].requests_per_day;
      const monthLimit = this.limits[api].requests_per_month;
      const dayPercent = dayLimit ? (usage.requests_today / dayLimit * 100).toFixed(1) : 'N/A';
      const monthPercent = monthLimit ? (usage.requests_this_month / monthLimit * 100).toFixed(1) : 'N/A';
      
      const status = usage.error_count > 0 ? '⚠️' : '✅';
      
      report += `| ${api} | ${usage.requests_today} (${dayPercent}%) | ${usage.requests_this_month} (${monthPercent}%) | ${usage.total_requests} | $${usage.estimated_cost.toFixed(2)} | ${usage.error_count} | ${status} |\n`;
    });

    // Recent Alerts
    if (summary.alerts.length > 0) {
      report += '\n## Recent Alerts (Last 24h)\n\n';
      summary.alerts.forEach(alert => {
        report += `- **${alert.severity}**: ${alert.api} - ${alert.message} (${alert.timestamp})\n`;
      });
    }

    return report;
  }
}

module.exports = APIMonitor;