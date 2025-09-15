/**
 * Research System Configuration
 * Centralized configuration management for the threat intelligence source discovery system
 */

export const researchConfig = {
    // Global research system settings
    system: {
        enabled: true,
        discoveryInterval: 24 * 60 * 60 * 1000, // 24 hours
        maxConcurrentDiscoveries: 5,
        minConfidenceScore: 0.6,
        outputPath: 'data/discovery',
        logLevel: 'info'
    },

    // GitHub Mining Agent Configuration
    github: {
        enabled: true,
        apiToken: process.env.GITHUB_TOKEN,
        searchLimit: 100,
        rateLimit: 5000, // milliseconds between requests
        maxPages: 10,
        searchPatterns: {
            tools: [
                'threat intelligence platform',
                'threat hunting tool',
                'cybersecurity intelligence',
                'malware analysis tool',
                'ioc extractor',
                'threat feed',
                'security intelligence',
                'cyber threat',
                'threat detection',
                'incident response tool'
            ],
            feeds: [
                'threat feed',
                'ioc feed',
                'malware feed',
                'blocklist',
                'blacklist',
                'threat indicators',
                'cybersecurity feed',
                'security feed',
                'threat data',
                'threat intelligence api'
            ],
            databases: [
                'breach database',
                'vulnerability database',
                'exploit database',
                'malware database',
                'threat actor database',
                'ransomware database',
                'phishing database',
                'botnet database',
                'cybercrime database'
            ]
        }
    },

    // Web Crawler Configuration
    webCrawler: {
        enabled: true,
        maxDepth: 2,
        maxPagesPerDomain: 20,
        requestDelay: 1000,
        timeout: 10000,
        userAgent: 'Dolon-Threat-Intelligence-Research-Bot/1.0',
        respectRobotsTxt: true,
        maxRetries: 3,
        seedUrls: [
            'https://abuse.ch/',
            'https://www.threatcrowd.org/',
            'https://www.virustotal.com/',
            'https://www.hybrid-analysis.com/',
            'https://malware.news/',
            'https://www.malware-traffic-analysis.net/',
            'https://urlhaus.abuse.ch/',
            'https://feodotracker.abuse.ch/',
            'https://threatfox.abuse.ch/',
            'https://www.spamhaus.org/',
            'https://www.team-cymru.com/',
            'https://www.malwaredomainlist.com/',
            'https://www.blocklist.de/',
            'https://www.dshield.org/',
            'https://www.phishtank.com/',
            'https://openphish.com/',
            'https://www.badips.com/',
            'https://www.malc0de.com/',
            'https://www.emergingthreats.net/'
        ]
    },

    // News Monitor Configuration
    newsMonitor: {
        enabled: true,
        updateInterval: 6 * 60 * 60 * 1000, // 6 hours
        maxArticlesPerFeed: 50,
        requestTimeout: 15000,
        userAgent: 'Dolon-News-Monitor/1.0',
        maxRetries: 3,
        feeds: [
            // Major cybersecurity news sites
            { url: 'https://feeds.feedburner.com/TheHackersNews', name: 'The Hacker News', type: 'rss', enabled: true },
            { url: 'https://krebsonsecurity.com/feed/', name: 'Krebs on Security', type: 'rss', enabled: true },
            { url: 'https://www.bleepingcomputer.com/feed/', name: 'Bleeping Computer', type: 'rss', enabled: true },
            { url: 'https://www.securityweek.com/feed/', name: 'Security Week', type: 'rss', enabled: true },
            { url: 'https://threatpost.com/feed/', name: 'Threatpost', type: 'rss', enabled: true },
            { url: 'https://www.darkreading.com/rss_simple.asp', name: 'Dark Reading', type: 'rss', enabled: true },
            
            // Threat intelligence specific
            { url: 'https://www.recordedfuture.com/feed/', name: 'Recorded Future', type: 'rss', enabled: true },
            { url: 'https://www.crowdstrike.com/blog/feed/', name: 'CrowdStrike', type: 'rss', enabled: true },
            { url: 'https://www.fireeye.com/blog/feed/', name: 'Mandiant', type: 'rss', enabled: true },
            
            // Government and CERT feeds
            { url: 'https://www.cisa.gov/cybersecurity-advisories/rss.xml', name: 'CISA Advisories', type: 'rss', enabled: true },
            { url: 'https://www.us-cert.gov/ncas/alerts.xml', name: 'US-CERT Alerts', type: 'rss', enabled: true },
            
            // Academic sources
            { url: 'https://arxiv.org/rss/cs.CR', name: 'arXiv Cryptography and Security', type: 'rss', enabled: true }
        ]
    },

    // API Tester Configuration
    apiTester: {
        enabled: true,
        timeout: 30000,
        maxRedirects: 5,
        userAgent: 'Dolon-Threat-Intelligence-API-Tester/1.0',
        retryAttempts: 3,
        retryDelay: 2000,
        validateSSL: true,
        rateLimit: 1000,
        testSuites: {
            connectivity: { enabled: true, weight: 0.2 },
            endpoints: { enabled: true, weight: 0.15 },
            responseFormat: { enabled: true, weight: 0.2 },
            dataQuality: { enabled: true, weight: 0.25 },
            authentication: { enabled: true, weight: 0.05 },
            rateLimit: { enabled: true, weight: 0.05 },
            documentation: { enabled: true, weight: 0.05 },
            reliability: { enabled: true, weight: 0.15 }
        }
    },

    // Source Quality Rater Configuration
    sourceQualityRater: {
        minScore: 0.3,
        maxRiskFactors: 3,
        weights: {
            domain: 0.3,
            content: 0.25,
            context: 0.25,
            category: 0.2
        },
        riskFactorWeights: {
            no_https: 0.3,
            suspicious_domain: 0.4,
            no_contact_info: 0.1,
            broken_links: 0.15,
            outdated_content: 0.2,
            unknown_organization: 0.1
        }
    },

    // Database and Storage Configuration
    database: {
        enabled: true,
        type: 'file', // 'file' or 'sqlite' or 'postgresql'
        connectionString: process.env.DATABASE_URL,
        tables: {
            discoveredSources: 'discovered_sources',
            qualityAssessments: 'quality_assessments',
            apiTests: 'api_tests',
            discoveryReports: 'discovery_reports'
        },
        retentionDays: 365 // Keep discovery data for 1 year
    },

    // Reporting Configuration
    reporting: {
        enabled: true,
        outputPath: 'output/reports/research',
        formats: ['json', 'csv', 'html'],
        schedules: {
            daily: { enabled: true, time: '06:00' },
            weekly: { enabled: true, day: 'monday', time: '07:00' },
            monthly: { enabled: true, day: 1, time: '08:00' }
        },
        emailNotifications: {
            enabled: false,
            recipients: [],
            highQualitySourceThreshold: 0.8,
            newSourceCountThreshold: 10
        }
    },

    // Integration Configuration
    integration: {
        // Integration with main Dolon platform
        dolon: {
            enabled: true,
            autoImportSources: false, // Manual review required
            minimumQualityScore: 0.7,
            categoriesSupported: ['api', 'database', 'tool', 'analysis'],
            notificationWebhook: process.env.DOLON_WEBHOOK_URL
        },

        // External service integrations
        external: {
            slack: {
                enabled: false,
                webhookUrl: process.env.SLACK_WEBHOOK_URL,
                channel: '#threat-intelligence',
                notifyOnHighQualitySources: true
            },
            telegram: {
                enabled: false,
                botToken: process.env.TELEGRAM_BOT_TOKEN,
                chatId: process.env.TELEGRAM_CHAT_ID
            },
            discord: {
                enabled: false,
                webhookUrl: process.env.DISCORD_WEBHOOK_URL
            }
        }
    },

    // Security and Rate Limiting
    security: {
        rateLimiting: {
            enabled: true,
            requestsPerMinute: 30,
            burstLimit: 10
        },
        apiKeys: {
            github: process.env.GITHUB_TOKEN,
            virustotal: process.env.VIRUSTOTAL_API_KEY,
            abuseipdb: process.env.ABUSEIPDB_API_KEY
        },
        allowedDomains: [
            'github.com',
            'abuse.ch',
            'virustotal.com',
            'malwaredomainlist.com',
            'phishtank.com',
            'spamhaus.org',
            'team-cymru.com',
            'dshield.org',
            'emergingthreats.net',
            'malware.news',
            'hybrid-analysis.com',
            'arxiv.org'
        ],
        blockedDomains: [
            'malicious-site.com', // Example blocked domain
        ]
    }
};

/**
 * Validates the research configuration
 */
export function validateConfig(config = researchConfig) {
    const errors = [];

    // Check required environment variables
    if (config.github.enabled && !config.github.apiToken) {
        errors.push('GitHub token is required when GitHub mining is enabled');
    }

    // Validate intervals
    if (config.system.discoveryInterval < 60000) { // Less than 1 minute
        errors.push('Discovery interval must be at least 1 minute');
    }

    // Validate paths
    if (!config.system.outputPath) {
        errors.push('Output path is required');
    }

    // Validate confidence scores
    if (config.system.minConfidenceScore < 0 || config.system.minConfidenceScore > 1) {
        errors.push('Minimum confidence score must be between 0 and 1');
    }

    // Validate API tester configuration
    if (config.apiTester.timeout < 5000) {
        errors.push('API tester timeout should be at least 5 seconds');
    }

    return {
        valid: errors.length === 0,
        errors: errors
    };
}

/**
 * Merges user configuration with defaults
 */
export function mergeConfig(userConfig = {}) {
    return {
        ...researchConfig,
        ...userConfig,
        system: { ...researchConfig.system, ...(userConfig.system || {}) },
        github: { ...researchConfig.github, ...(userConfig.github || {}) },
        webCrawler: { ...researchConfig.webCrawler, ...(userConfig.webCrawler || {}) },
        newsMonitor: { ...researchConfig.newsMonitor, ...(userConfig.newsMonitor || {}) },
        apiTester: { ...researchConfig.apiTester, ...(userConfig.apiTester || {}) },
        sourceQualityRater: { ...researchConfig.sourceQualityRater, ...(userConfig.sourceQualityRater || {}) },
        database: { ...researchConfig.database, ...(userConfig.database || {}) },
        reporting: { ...researchConfig.reporting, ...(userConfig.reporting || {}) },
        integration: { ...researchConfig.integration, ...(userConfig.integration || {}) },
        security: { ...researchConfig.security, ...(userConfig.security || {}) }
    };
}

export default researchConfig;