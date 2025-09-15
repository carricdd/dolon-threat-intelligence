/**
 * Web Crawler - Discovers threat intelligence sources by crawling existing resources
 * Searches for "Related Links", "Other Projects", "Additional Resources" sections
 */

import axios from 'axios';
import * as cheerio from 'cheerio';
import { URL } from 'url';
import winston from 'winston';
import robotsParser from 'robots-parser';
import { DarknetResourcesParser } from './darknet-resources-parser.js';

class WebCrawler {
    constructor(config = {}) {
        this.config = {
            maxDepth: config.maxDepth || 2,
            maxPagesPerDomain: config.maxPagesPerDomain || 20,
            requestDelay: config.requestDelay || 1000,
            timeout: config.timeout || 10000,
            userAgent: config.userAgent || 'Dolon-Threat-Intelligence-Research-Bot/1.0',
            respectRobotsTxt: config.respectRobotsTxt !== false,
            maxRetries: config.maxRetries || 3,
            ...config
        };

        this.logger = config.logger || winston.createLogger({
            level: 'info',
            format: winston.format.simple()
        });

        this.visitedUrls = new Set();
        this.domainPageCount = new Map();
        this.robotsCache = new Map();
        this.queuedUrls = [];

        // Initialize darknet resources parser
        this.resourceParser = new DarknetResourcesParser();
        this.seedUrls = []; // Will be populated from darknet-resources.md
        this.seedUrlsLoaded = false;

        // Patterns to identify relevant sections
        this.linkSectionPatterns = [
            /related\s+links?/i,
            /additional\s+resources?/i,
            /other\s+projects?/i,
            /useful\s+links?/i,
            /external\s+links?/i,
            /similar\s+tools?/i,
            /more\s+resources?/i,
            /threat\s+intel\s+sources?/i,
            /data\s+sources?/i,
            /feeds?/i,
            /apis?/i,
            /partners?/i,
            /affiliates?/i,
            /community/i,
            /ecosystem/i
        ];

        // URL patterns that likely contain threat intelligence
        this.threatIntelPatterns = [
            /threat/i,
            /malware/i,
            /cybersecurity/i,
            /security/i,
            /ioc/i,
            /indicator/i,
            /intelligence/i,
            /breach/i,
            /vulnerability/i,
            /exploit/i,
            /ransomware/i,
            /phishing/i,
            /botnet/i,
            /abuse/i,
            /blacklist/i,
            /blocklist/i,
            /feed/i,
            /api/i
        ];
    }

    /**
     * Load seed URLs from darknet-resources.md if not already loaded
     */
    async loadSeedUrls() {
        if (this.seedUrlsLoaded) return;

        try {
            this.logger.info('🔍 Loading seed URLs from darknet-resources.md...');
            const parsedResources = await this.resourceParser.parseResources();
            
            // Get prioritized URLs for crawling (top 200 highest priority)
            const prioritizedUrls = this.resourceParser.getPrioritizedUrls(200);
            this.seedUrls = prioritizedUrls;
            
            this.logger.info(`✅ Loaded ${this.seedUrls.length} seed URLs from darknet-resources.md`);
            this.seedUrlsLoaded = true;
            
        } catch (error) {
            this.logger.warn('⚠️  Failed to load darknet-resources.md, using fallback URLs:', error.message);
            
            // Fallback to hardcoded URLs
            this.seedUrls = [
                'https://abuse.ch/',
                'https://ransomware.live',
                'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
                'https://haveibeenpwned.com/',
                'https://otx.alienvault.com/',
                'https://www.spamhaus.org/',
                'https://www.team-cymru.com/',
                'https://www.malwaredomainlist.com/'
            ];
            this.seedUrlsLoaded = true;
        }
    }

    async discoverSources() {
        this.logger.info('🕷️  Starting web crawler threat intelligence source discovery');
        const discoveredSources = [];

        try {
            // Load seed URLs from darknet-resources.md
            await this.loadSeedUrls();
            
            // Initialize crawl queue with seed URLs
            this.queuedUrls = [...this.seedUrls.map(url => ({ url, depth: 0 }))];
            
            this.logger.info(`🎯 Starting crawl with ${this.queuedUrls.length} seed URLs`);

            while (this.queuedUrls.length > 0) {
                const { url, depth } = this.queuedUrls.shift();
                
                try {
                    const sources = await this.crawlPage(url, depth);
                    discoveredSources.push(...sources);
                    
                    // Respect rate limiting
                    await this.sleep(this.config.requestDelay);
                    
                } catch (error) {
                    this.logger.debug(`Failed to crawl ${url}:`, error.message);
                }
            }

            this.logger.info(`Web crawler discovered ${discoveredSources.length} sources`);
            return discoveredSources;

        } catch (error) {
            this.logger.error('Web crawling failed:', error);
            throw error;
        }
    }

    async crawlPage(url, depth = 0) {
        const sources = [];

        // Skip if already visited or depth exceeded
        if (this.visitedUrls.has(url) || depth > this.config.maxDepth) {
            return sources;
        }

        // Check domain page limit
        const domain = this.extractDomain(url);
        const domainCount = this.domainPageCount.get(domain) || 0;
        if (domainCount >= this.config.maxPagesPerDomain) {
            return sources;
        }

        // Check robots.txt
        if (this.config.respectRobotsTxt && !(await this.canCrawl(url))) {
            this.logger.debug(`Robots.txt disallows crawling: ${url}`);
            return sources;
        }

        try {
            this.logger.debug(`Crawling: ${url} (depth: ${depth})`);
            
            // Mark as visited and update domain count
            this.visitedUrls.add(url);
            this.domainPageCount.set(domain, domainCount + 1);

            // Fetch page content
            const response = await this.fetchWithRetry(url);
            if (!response || !response.data) {
                return sources;
            }

            // Parse HTML
            const $ = cheerio.load(response.data);
            
            // Extract sources from the page
            const pageSources = await this.extractSourcesFromPage($, url);
            sources.push(...pageSources);

            // Find links to crawl next (if not at max depth)
            if (depth < this.config.maxDepth) {
                const nextUrls = this.extractLinksForCrawling($, url, depth + 1);
                this.queuedUrls.push(...nextUrls);
            }

        } catch (error) {
            this.logger.debug(`Error crawling ${url}:`, error.message);
        }

        return sources;
    }

    async extractSourcesFromPage($, baseUrl) {
        const sources = [];

        try {
            // Look for specific sections that contain links
            const linkSections = this.findLinkSections($);
            
            for (const section of linkSections) {
                const sectionSources = this.extractSourcesFromSection($, section, baseUrl);
                sources.push(...sectionSources);
            }

            // Also extract general links that match threat intel patterns
            const generalSources = this.extractGeneralThreatIntelLinks($, baseUrl);
            sources.push(...generalSources);

        } catch (error) {
            this.logger.debug(`Error extracting sources from ${baseUrl}:`, error.message);
        }

        return sources;
    }

    findLinkSections($) {
        const sections = [];

        // Look for headings that match our patterns
        $('h1, h2, h3, h4, h5, h6').each((i, heading) => {
            const text = $(heading).text();
            
            if (this.linkSectionPatterns.some(pattern => pattern.test(text))) {
                sections.push({
                    element: heading,
                    title: text,
                    type: 'heading'
                });
            }
        });

        // Look for sections with class names or IDs that suggest link collections
        $('[class*="link"], [class*="resource"], [id*="link"], [id*="resource"]').each((i, element) => {
            if ($(element).find('a').length > 2) { // Must have multiple links
                sections.push({
                    element: element,
                    title: $(element).attr('class') || $(element).attr('id'),
                    type: 'section'
                });
            }
        });

        // Look for lists that might contain resource links
        $('ul, ol').each((i, list) => {
            const links = $(list).find('a');
            if (links.length >= 3) { // Must have at least 3 links
                const linkTexts = links.map((j, link) => $(link).text()).get().join(' ');
                if (this.threatIntelPatterns.some(pattern => pattern.test(linkTexts))) {
                    sections.push({
                        element: list,
                        title: 'Link list',
                        type: 'list'
                    });
                }
            }
        });

        return sections;
    }

    extractSourcesFromSection($, section, baseUrl) {
        const sources = [];
        let container;

        if (section.type === 'heading') {
            // Get content following the heading
            container = $(section.element).nextUntil('h1, h2, h3, h4, h5, h6').addBack();
        } else {
            container = $(section.element);
        }

        // Extract all links from the section
        container.find('a').each((i, link) => {
            try {
                const href = $(link).attr('href');
                const text = $(link).text().trim();
                const title = $(link).attr('title') || '';

                if (href && this.isValidThreatIntelUrl(href, text, title)) {
                    const absoluteUrl = this.resolveUrl(href, baseUrl);
                    
                    if (absoluteUrl && !this.visitedUrls.has(absoluteUrl)) {
                        sources.push({
                            url: absoluteUrl,
                            name: text || this.extractNameFromUrl(absoluteUrl),
                            description: this.generateDescription(text, title, section.title),
                            type: 'external_link',
                            category: this.categorizeUrl(absoluteUrl, text),
                            sourceType: 'web_crawl',
                            metadata: {
                                foundIn: section.title,
                                sourceUrl: baseUrl,
                                linkText: text,
                                linkTitle: title,
                                sectionType: section.type,
                                crawledAt: new Date().toISOString()
                            },
                            confidence: this.calculateLinkConfidence(absoluteUrl, text, title, section)
                        });
                    }
                }
            } catch (error) {
                this.logger.debug('Error processing link:', error.message);
            }
        });

        return sources;
    }

    extractGeneralThreatIntelLinks($, baseUrl) {
        const sources = [];

        $('a').each((i, link) => {
            try {
                const href = $(link).attr('href');
                const text = $(link).text().trim();
                const title = $(link).attr('title') || '';

                if (href && this.isValidThreatIntelUrl(href, text, title)) {
                    const absoluteUrl = this.resolveUrl(href, baseUrl);
                    
                    if (absoluteUrl && 
                        !this.visitedUrls.has(absoluteUrl) && 
                        !sources.some(s => s.url === absoluteUrl)) {
                        
                        sources.push({
                            url: absoluteUrl,
                            name: text || this.extractNameFromUrl(absoluteUrl),
                            description: this.generateDescription(text, title, 'General page content'),
                            type: 'external_link',
                            category: this.categorizeUrl(absoluteUrl, text),
                            sourceType: 'web_crawl',
                            metadata: {
                                foundIn: 'General content',
                                sourceUrl: baseUrl,
                                linkText: text,
                                linkTitle: title,
                                crawledAt: new Date().toISOString()
                            },
                            confidence: this.calculateLinkConfidence(absoluteUrl, text, title, null)
                        });
                    }
                }
            } catch (error) {
                this.logger.debug('Error processing general link:', error.message);
            }
        });

        // Limit general links to avoid noise
        return sources.slice(0, 10);
    }

    extractLinksForCrawling($, baseUrl, nextDepth) {
        const links = [];

        // Only follow links that are likely to have more threat intel resources
        $('a').each((i, link) => {
            const href = $(link).attr('href');
            const text = $(link).text().trim().toLowerCase();

            if (href) {
                const absoluteUrl = this.resolveUrl(href, baseUrl);
                
                if (absoluteUrl && 
                    !this.visitedUrls.has(absoluteUrl) &&
                    this.shouldCrawlNext(absoluteUrl, text)) {
                    
                    links.push({ url: absoluteUrl, depth: nextDepth });
                }
            }
        });

        // Limit links to avoid overwhelming the crawler
        return links.slice(0, 5);
    }

    shouldCrawlNext(url, linkText) {
        // Don't crawl if it's a file download
        if (url.match(/\.(pdf|doc|docx|zip|tar|gz|exe|dmg|iso)$/i)) {
            return false;
        }

        // Don't crawl social media or generic sites
        const excludeDomains = [
            'facebook.com', 'twitter.com', 'linkedin.com', 'youtube.com',
            'google.com', 'bing.com', 'yahoo.com', 'amazon.com'
        ];

        if (excludeDomains.some(domain => url.includes(domain))) {
            return false;
        }

        // Prefer links with threat intel keywords
        const crawlKeywords = [
            'resources', 'links', 'tools', 'projects', 'community',
            'threat', 'security', 'malware', 'intelligence', 'analysis'
        ];

        return crawlKeywords.some(keyword => 
            url.toLowerCase().includes(keyword) || 
            linkText.includes(keyword)
        );
    }

    isValidThreatIntelUrl(url, text, title) {
        const fullText = `${url} ${text} ${title}`.toLowerCase();
        
        // Must contain threat intel keywords
        const hasKeywords = this.threatIntelPatterns.some(pattern => pattern.test(fullText));
        if (!hasKeywords) return false;

        // Skip internal page anchors and javascript links
        if (url.startsWith('#') || url.startsWith('javascript:')) return false;

        // Skip email links
        if (url.startsWith('mailto:')) return false;

        return true;
    }

    categorizeUrl(url, text) {
        const content = `${url} ${text}`.toLowerCase();

        if (content.includes('api') || content.includes('feed')) return 'api';
        if (content.includes('tool') || content.includes('scanner')) return 'tool';
        if (content.includes('database') || content.includes('list')) return 'database';
        if (content.includes('analysis') || content.includes('report')) return 'analysis';
        if (content.includes('news') || content.includes('blog')) return 'news';
        
        return 'resource';
    }

    generateDescription(text, title, section) {
        const parts = [text, title, `from ${section}`].filter(Boolean);
        return parts.join(' - ').substring(0, 200);
    }

    calculateLinkConfidence(url, text, title, section) {
        let confidence = 0.3; // Base confidence for crawled links

        // High confidence indicators
        const content = `${url} ${text} ${title}`.toLowerCase();
        
        if (content.includes('api')) confidence += 0.2;
        if (content.includes('threat') || content.includes('intelligence')) confidence += 0.2;
        if (content.includes('malware') || content.includes('ioc')) confidence += 0.1;

        // Section type bonus
        if (section) {
            if (section.title.toLowerCase().includes('resources')) confidence += 0.1;
            if (section.title.toLowerCase().includes('links')) confidence += 0.1;
        }

        // Domain reputation
        if (url.includes('.gov') || url.includes('.edu')) confidence += 0.2;
        if (url.includes('abuse.ch')) confidence += 0.3;

        return Math.min(confidence, 1.0);
    }

    extractNameFromUrl(url) {
        try {
            const parsedUrl = new URL(url);
            return parsedUrl.hostname.replace('www.', '');
        } catch {
            return url;
        }
    }

    resolveUrl(href, baseUrl) {
        try {
            return new URL(href, baseUrl).toString();
        } catch {
            return null;
        }
    }

    extractDomain(url) {
        try {
            return new URL(url).hostname;
        } catch {
            return null;
        }
    }

    async canCrawl(url) {
        try {
            const robotsUrl = new URL('/robots.txt', url).toString();
            
            if (this.robotsCache.has(robotsUrl)) {
                const robots = this.robotsCache.get(robotsUrl);
                return robots.isAllowed(url, this.config.userAgent);
            }

            // Fetch robots.txt
            const response = await axios.get(robotsUrl, {
                timeout: 5000,
                headers: { 'User-Agent': this.config.userAgent }
            });

            const robots = robotsParser(robotsUrl, response.data);
            this.robotsCache.set(robotsUrl, robots);
            
            return robots.isAllowed(url, this.config.userAgent);
            
        } catch {
            // If robots.txt is not accessible, allow crawling
            return true;
        }
    }

    async fetchWithRetry(url, retryCount = 0) {
        try {
            const response = await axios.get(url, {
                timeout: this.config.timeout,
                headers: {
                    'User-Agent': this.config.userAgent,
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
                },
                maxRedirects: 5
            });

            return response;

        } catch (error) {
            if (retryCount < this.config.maxRetries && 
                (error.code === 'ECONNRESET' || error.response?.status >= 500)) {
                
                this.logger.debug(`Retrying ${url} (attempt ${retryCount + 1})`);
                await this.sleep(1000 * (retryCount + 1)); // Exponential backoff
                return this.fetchWithRetry(url, retryCount + 1);
            }

            throw error;
        }
    }

    async sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    // Public methods for external control
    addSeedUrl(url) {
        if (!this.visitedUrls.has(url)) {
            this.queuedUrls.push({ url, depth: 0 });
        }
    }

    getVisitedUrls() {
        return Array.from(this.visitedUrls);
    }

    getDomainStats() {
        return Object.fromEntries(this.domainPageCount);
    }

    clearCache() {
        this.visitedUrls.clear();
        this.domainPageCount.clear();
        this.robotsCache.clear();
        this.queuedUrls = [];
    }
}

export { WebCrawler };