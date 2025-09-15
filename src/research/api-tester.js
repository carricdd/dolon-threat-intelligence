/**
 * API Tester - Automated testing system for discovered threat intelligence APIs
 * Tests functionality, response format, data quality, and reliability
 */

import axios from 'axios';
import https from 'https';
import winston from 'winston';
import { URL } from 'url';

class ApiTester {
    constructor(config = {}) {
        this.config = {
            timeout: config.timeout || 30000,
            maxRedirects: config.maxRedirects || 5,
            userAgent: config.userAgent || 'Dolon-Threat-Intelligence-API-Tester/1.0',
            retryAttempts: config.retryAttempts || 3,
            retryDelay: config.retryDelay || 2000,
            validateSSL: config.validateSSL !== false,
            rateLimit: config.rateLimit || 1000,
            ...config
        };

        this.logger = config.logger || winston.createLogger({
            level: 'info',
            format: winston.format.simple()
        });

        // Common API endpoints and patterns to test
        this.commonEndpoints = [
            '/',
            '/api',
            '/v1',
            '/v2',
            '/latest',
            '/recent',
            '/feed',
            '/feeds',
            '/iocs',
            '/indicators',
            '/threats',
            '/malware',
            '/domains',
            '/ips',
            '/urls',
            '/hashes',
            '/status',
            '/health',
            '/info'
        ];

        // Common query parameters for threat intel APIs
        this.commonParams = [
            {},
            { format: 'json' },
            { limit: '10' },
            { type: 'all' },
            { category: 'malware' },
            { days: '1' },
            { recent: 'true' },
            { page: '1' }
        ];

        // Expected response formats for threat intelligence
        this.expectedFormats = {
            json: ['application/json', 'text/json'],
            xml: ['application/xml', 'text/xml'],
            csv: ['text/csv', 'application/csv'],
            txt: ['text/plain']
        };

        // Threat intelligence data patterns
        this.threatIntelPatterns = {
            ipAddress: /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g,
            domain: /\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\b/g,
            md5Hash: /\b[a-f0-9]{32}\b/gi,
            sha1Hash: /\b[a-f0-9]{40}\b/gi,
            sha256Hash: /\b[a-f0-9]{64}\b/gi,
            url: /https?:\/\/[^\s]+/g,
            email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g
        };

        // Initialize HTTP client with custom settings
        this.httpClient = axios.create({
            timeout: this.config.timeout,
            maxRedirects: this.config.maxRedirects,
            headers: {
                'User-Agent': this.config.userAgent,
                'Accept': 'application/json,text/plain,application/xml,text/csv,*/*'
            },
            httpsAgent: new https.Agent({
                rejectUnauthorized: this.config.validateSSL
            })
        });
    }

    async testSource(source) {
        this.logger.info(`Testing API source: ${source.url}`);
        
        const testResult = {
            sourceId: source.id,
            url: source.url,
            status: 'unknown',
            testedAt: new Date().toISOString(),
            tests: {},
            score: 0,
            recommendations: [],
            errors: []
        };

        try {
            // Comprehensive API testing
            await this.runTestSuite(source, testResult);
            
            // Calculate overall score
            testResult.score = this.calculateOverallScore(testResult);
            
            // Generate recommendations
            testResult.recommendations = this.generateRecommendations(testResult);

            // Determine final status
            testResult.status = this.determineStatus(testResult);

            this.logger.info(`API test completed for ${source.url}: ${testResult.status} (score: ${testResult.score})`);

        } catch (error) {
            testResult.status = 'failed';
            testResult.errors.push(`Test suite failed: ${error.message}`);
            this.logger.error(`API test failed for ${source.url}:`, error);
        }

        return testResult;
    }

    async runTestSuite(source, testResult) {
        const tests = [
            { name: 'connectivity', test: this.testConnectivity.bind(this) },
            { name: 'endpoints', test: this.testEndpoints.bind(this) },
            { name: 'responseFormat', test: this.testResponseFormat.bind(this) },
            { name: 'dataQuality', test: this.testDataQuality.bind(this) },
            { name: 'authentication', test: this.testAuthentication.bind(this) },
            { name: 'rateLimit', test: this.testRateLimit.bind(this) },
            { name: 'documentation', test: this.testDocumentation.bind(this) },
            { name: 'reliability', test: this.testReliability.bind(this) }
        ];

        for (const { name, test } of tests) {
            try {
                this.logger.debug(`Running ${name} test for ${source.url}`);
                testResult.tests[name] = await test(source);
                
                // Rate limiting between tests
                await this.sleep(this.config.rateLimit);
                
            } catch (error) {
                testResult.tests[name] = {
                    status: 'failed',
                    error: error.message,
                    score: 0
                };
                testResult.errors.push(`${name} test failed: ${error.message}`);
                this.logger.debug(`${name} test failed for ${source.url}:`, error);
            }
        }
    }

    async testConnectivity(source) {
        const test = {
            status: 'unknown',
            responseTime: null,
            statusCode: null,
            headers: {},
            score: 0
        };

        const startTime = Date.now();
        
        try {
            const response = await this.httpClient.get(source.url);
            const responseTime = Date.now() - startTime;
            
            test.status = 'success';
            test.responseTime = responseTime;
            test.statusCode = response.status;
            test.headers = response.headers;
            
            // Score based on response time and status
            if (response.status === 200) {
                test.score = responseTime < 2000 ? 1.0 : responseTime < 5000 ? 0.8 : 0.6;
            } else if (response.status < 300) {
                test.score = 0.7;
            } else {
                test.score = 0.3;
            }

        } catch (error) {
            test.status = 'failed';
            test.error = error.message;
            test.score = 0;
        }

        return test;
    }

    async testEndpoints(source) {
        const test = {
            status: 'unknown',
            testedEndpoints: [],
            workingEndpoints: [],
            score: 0
        };

        let workingCount = 0;
        const baseUrl = source.url.replace(/\/$/, '');

        for (const endpoint of this.commonEndpoints) {
            try {
                const testUrl = `${baseUrl}${endpoint}`;
                const response = await this.httpClient.get(testUrl);
                
                const endpointResult = {
                    endpoint: endpoint,
                    url: testUrl,
                    status: response.status,
                    contentType: response.headers['content-type'],
                    responseSize: response.data ? response.data.length : 0,
                    working: response.status === 200
                };

                test.testedEndpoints.push(endpointResult);
                
                if (response.status === 200) {
                    test.workingEndpoints.push(endpointResult);
                    workingCount++;
                }

            } catch (error) {
                test.testedEndpoints.push({
                    endpoint: endpoint,
                    url: `${baseUrl}${endpoint}`,
                    error: error.message,
                    working: false
                });
            }

            await this.sleep(500); // Rate limiting between endpoint tests
        }

        test.status = workingCount > 0 ? 'success' : 'failed';
        test.score = Math.min(workingCount / 5, 1.0); // Score based on working endpoints

        return test;
    }

    async testResponseFormat(source) {
        const test = {
            status: 'unknown',
            formats: [],
            preferredFormat: null,
            score: 0
        };

        const endpointsToTest = [source.url];
        
        // Add working endpoints from previous test if available
        if (test.workingEndpoints) {
            endpointsToTest.push(...test.workingEndpoints.slice(0, 3).map(e => e.url));
        }

        for (const url of endpointsToTest) {
            try {
                const response = await this.httpClient.get(url);
                const contentType = response.headers['content-type'] || '';
                const data = response.data;

                const formatResult = {
                    url: url,
                    contentType: contentType,
                    format: this.detectFormat(contentType, data),
                    structured: this.isStructuredData(data),
                    threatIntelContent: this.containsThreatIntelData(data)
                };

                test.formats.push(formatResult);

            } catch (error) {
                // Continue testing other endpoints
            }
        }

        // Determine preferred format and score
        const validFormats = test.formats.filter(f => f.structured && f.threatIntelContent);
        if (validFormats.length > 0) {
            test.status = 'success';
            test.preferredFormat = validFormats[0];
            test.score = validFormats.length > 1 ? 1.0 : 0.8;
        } else if (test.formats.length > 0) {
            test.status = 'partial';
            test.score = 0.4;
        } else {
            test.status = 'failed';
            test.score = 0;
        }

        return test;
    }

    async testDataQuality(source) {
        const test = {
            status: 'unknown',
            samples: [],
            indicators: {
                ips: 0,
                domains: 0,
                hashes: 0,
                urls: 0,
                emails: 0
            },
            quality: {
                freshness: 0,
                completeness: 0,
                validity: 0
            },
            score: 0
        };

        try {
            // Test main endpoint and a few working ones
            const urlsToTest = [source.url];
            
            for (const url of urlsToTest) {
                try {
                    const response = await this.httpClient.get(url);
                    const sample = {
                        url: url,
                        contentLength: response.data ? response.data.length : 0,
                        indicators: this.extractThreatIndicators(response.data),
                        timestamp: new Date().toISOString()
                    };

                    test.samples.push(sample);
                    
                    // Aggregate indicators
                    for (const [type, count] of Object.entries(sample.indicators)) {
                        test.indicators[type] = (test.indicators[type] || 0) + count;
                    }

                } catch (error) {
                    // Continue with other URLs
                }
            }

            // Calculate quality metrics
            const totalIndicators = Object.values(test.indicators).reduce((sum, count) => sum + count, 0);
            
            test.quality.validity = totalIndicators > 0 ? 1.0 : 0;
            test.quality.completeness = Math.min(Object.keys(test.indicators).filter(k => test.indicators[k] > 0).length / 5, 1.0);
            test.quality.freshness = 0.8; // Assume fresh data for now, would need timestamp analysis

            test.status = totalIndicators > 0 ? 'success' : 'failed';
            test.score = (test.quality.validity + test.quality.completeness + test.quality.freshness) / 3;

        } catch (error) {
            test.status = 'failed';
            test.error = error.message;
            test.score = 0;
        }

        return test;
    }

    async testAuthentication(source) {
        const test = {
            status: 'unknown',
            authRequired: false,
            authMethods: [],
            publicAccess: false,
            score: 0
        };

        try {
            // Test without authentication
            const response = await this.httpClient.get(source.url);
            
            if (response.status === 200) {
                test.publicAccess = true;
                test.status = 'success';
                test.score = 1.0; // Public access is good for open threat intel
            }

        } catch (error) {
            if (error.response) {
                const status = error.response.status;
                
                if (status === 401 || status === 403) {
                    test.authRequired = true;
                    test.status = 'auth_required';
                    test.score = 0.5; // Reduces accessibility but might indicate premium data
                    
                    // Check for auth method hints in response headers
                    const wwwAuth = error.response.headers['www-authenticate'];
                    if (wwwAuth) {
                        test.authMethods.push(wwwAuth);
                    }
                } else {
                    test.status = 'failed';
                    test.error = `HTTP ${status}: ${error.message}`;
                    test.score = 0;
                }
            } else {
                test.status = 'failed';
                test.error = error.message;
                test.score = 0;
            }
        }

        return test;
    }

    async testRateLimit(source) {
        const test = {
            status: 'unknown',
            hasRateLimit: false,
            rateLimitInfo: {},
            consecutiveRequests: 0,
            score: 0
        };

        try {
            // Make a few consecutive requests to test rate limiting
            const maxRequests = 5;
            let successfulRequests = 0;

            for (let i = 0; i < maxRequests; i++) {
                try {
                    const response = await this.httpClient.get(source.url);
                    successfulRequests++;

                    // Check for rate limit headers
                    const headers = response.headers;
                    if (headers['x-ratelimit-limit'] || headers['x-rate-limit'] || headers['ratelimit-limit']) {
                        test.hasRateLimit = true;
                        test.rateLimitInfo = {
                            limit: headers['x-ratelimit-limit'] || headers['x-rate-limit'] || headers['ratelimit-limit'],
                            remaining: headers['x-ratelimit-remaining'] || headers['x-rate-limit-remaining'],
                            reset: headers['x-ratelimit-reset'] || headers['x-rate-limit-reset']
                        };
                    }

                    await this.sleep(200); // Small delay between requests

                } catch (error) {
                    if (error.response && error.response.status === 429) {
                        test.hasRateLimit = true;
                        test.rateLimitInfo.hitLimit = true;
                        break;
                    }
                }
            }

            test.consecutiveRequests = successfulRequests;
            test.status = successfulRequests > 0 ? 'success' : 'failed';
            
            // Score: Having reasonable rate limits is actually good
            if (test.hasRateLimit && successfulRequests >= 3) {
                test.score = 1.0;
            } else if (successfulRequests >= 3) {
                test.score = 0.8;
            } else {
                test.score = 0.3;
            }

        } catch (error) {
            test.status = 'failed';
            test.error = error.message;
            test.score = 0;
        }

        return test;
    }

    async testDocumentation(source) {
        const test = {
            status: 'unknown',
            hasDocumentation: false,
            docUrls: [],
            score: 0
        };

        const docEndpoints = [
            '/docs',
            '/api/docs',
            '/documentation',
            '/help',
            '/readme',
            '/swagger',
            '/openapi',
            '/api-docs'
        ];

        const baseUrl = source.url.replace(/\/$/, '');

        for (const endpoint of docEndpoints) {
            try {
                const docUrl = `${baseUrl}${endpoint}`;
                const response = await this.httpClient.get(docUrl);
                
                if (response.status === 200) {
                    test.hasDocumentation = true;
                    test.docUrls.push(docUrl);
                }

            } catch (error) {
                // Continue checking other endpoints
            }
        }

        test.status = test.hasDocumentation ? 'success' : 'not_found';
        test.score = test.hasDocumentation ? 1.0 : 0.3; // Docs are helpful but not essential

        return test;
    }

    async testReliability(source) {
        const test = {
            status: 'unknown',
            attempts: 0,
            successes: 0,
            failures: 0,
            averageResponseTime: 0,
            reliability: 0,
            score: 0
        };

        const testAttempts = 3;
        const responseTimes = [];

        for (let i = 0; i < testAttempts; i++) {
            test.attempts++;
            const startTime = Date.now();

            try {
                await this.httpClient.get(source.url);
                test.successes++;
                responseTimes.push(Date.now() - startTime);

            } catch (error) {
                test.failures++;
            }

            // Wait between reliability tests
            if (i < testAttempts - 1) {
                await this.sleep(2000);
            }
        }

        test.reliability = test.successes / test.attempts;
        test.averageResponseTime = responseTimes.length > 0 
            ? responseTimes.reduce((sum, time) => sum + time, 0) / responseTimes.length 
            : 0;

        test.status = test.reliability >= 0.8 ? 'reliable' : 
                     test.reliability >= 0.5 ? 'moderate' : 'unreliable';

        // Score based on reliability and response time
        test.score = test.reliability * (test.averageResponseTime < 3000 ? 1.0 : 0.8);

        return test;
    }

    // Helper methods

    detectFormat(contentType, data) {
        if (contentType.includes('json')) return 'json';
        if (contentType.includes('xml')) return 'xml';
        if (contentType.includes('csv')) return 'csv';
        if (contentType.includes('text')) return 'text';

        // Try to detect from data content
        if (typeof data === 'string') {
            const trimmed = data.trim();
            if (trimmed.startsWith('{') || trimmed.startsWith('[')) return 'json';
            if (trimmed.startsWith('<')) return 'xml';
        }

        return 'unknown';
    }

    isStructuredData(data) {
        try {
            if (typeof data === 'object') return true;
            if (typeof data === 'string') {
                const trimmed = data.trim();
                return trimmed.startsWith('{') || trimmed.startsWith('[') || trimmed.startsWith('<');
            }
        } catch {
            // Continue
        }
        return false;
    }

    containsThreatIntelData(data) {
        if (!data) return false;
        
        const dataStr = typeof data === 'string' ? data : JSON.stringify(data);
        const indicators = this.extractThreatIndicators(dataStr);
        
        return Object.values(indicators).some(count => count > 0);
    }

    extractThreatIndicators(data) {
        if (!data || typeof data !== 'string') {
            return { ips: 0, domains: 0, hashes: 0, urls: 0, emails: 0 };
        }

        return {
            ips: (data.match(this.threatIntelPatterns.ipAddress) || []).length,
            domains: (data.match(this.threatIntelPatterns.domain) || []).length,
            hashes: [
                ...(data.match(this.threatIntelPatterns.md5Hash) || []),
                ...(data.match(this.threatIntelPatterns.sha1Hash) || []),
                ...(data.match(this.threatIntelPatterns.sha256Hash) || [])
            ].length,
            urls: (data.match(this.threatIntelPatterns.url) || []).length,
            emails: (data.match(this.threatIntelPatterns.email) || []).length
        };
    }

    calculateOverallScore(testResult) {
        const testScores = Object.values(testResult.tests)
            .map(test => test.score || 0)
            .filter(score => score > 0);

        if (testScores.length === 0) return 0;

        // Weighted average with emphasis on critical tests
        const weights = {
            connectivity: 0.2,
            endpoints: 0.15,
            responseFormat: 0.2,
            dataQuality: 0.25,
            authentication: 0.05,
            rateLimit: 0.05,
            documentation: 0.05,
            reliability: 0.15
        };

        let totalWeighted = 0;
        let totalWeight = 0;

        for (const [testName, test] of Object.entries(testResult.tests)) {
            const weight = weights[testName] || 0.1;
            totalWeighted += (test.score || 0) * weight;
            totalWeight += weight;
        }

        return totalWeight > 0 ? Math.round((totalWeighted / totalWeight) * 100) / 100 : 0;
    }

    generateRecommendations(testResult) {
        const recommendations = [];

        // Check individual test results for recommendations
        if (testResult.tests.connectivity?.score < 0.7) {
            recommendations.push({
                type: 'performance',
                message: 'API response times are slow, consider caching or alternative endpoints',
                priority: 'medium'
            });
        }

        if (testResult.tests.dataQuality?.score < 0.6) {
            recommendations.push({
                type: 'quality',
                message: 'Limited threat intelligence data detected, verify API endpoints and parameters',
                priority: 'high'
            });
        }

        if (testResult.tests.authentication?.authRequired) {
            recommendations.push({
                type: 'access',
                message: 'API requires authentication, obtain necessary credentials for full access',
                priority: 'high'
            });
        }

        if (testResult.tests.reliability?.reliability < 0.8) {
            recommendations.push({
                type: 'reliability',
                message: 'API reliability is inconsistent, implement retry logic and error handling',
                priority: 'medium'
            });
        }

        if (testResult.tests.documentation?.hasDocumentation === false) {
            recommendations.push({
                type: 'documentation',
                message: 'No API documentation found, manual investigation may be needed',
                priority: 'low'
            });
        }

        return recommendations;
    }

    determineStatus(testResult) {
        if (testResult.score >= 0.8) return 'excellent';
        if (testResult.score >= 0.6) return 'good';
        if (testResult.score >= 0.4) return 'fair';
        if (testResult.score >= 0.2) return 'poor';
        return 'failed';
    }

    async sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }
}

export { ApiTester };