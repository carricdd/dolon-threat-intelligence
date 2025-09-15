/**
 * News Monitor - Tracks cybersecurity news sources for mentions of new threat intelligence platforms
 * Monitors RSS feeds, security blogs, and research papers for emerging threat intelligence sources
 */

import axios from 'axios';
import * as cheerio from 'cheerio';
import xml2js from 'xml2js';
import winston from 'winston';
import { URL } from 'url';

class NewsMonitor {
    constructor(config = {}) {
        this.config = {
            updateInterval: config.updateInterval || 6 * 60 * 60 * 1000, // 6 hours
            maxArticlesPerFeed: config.maxArticlesPerFeed || 50,
            requestTimeout: config.requestTimeout || 15000,
            userAgent: config.userAgent || 'Dolon-News-Monitor/1.0',
            maxRetries: config.maxRetries || 3,
            ...config
        };

        this.logger = config.logger || winston.createLogger({
            level: 'info',
            format: winston.format.simple()
        });

        // Security news RSS feeds and sources
        this.newsFeeds = [
            // Major cybersecurity news sites
            { url: 'https://feeds.feedburner.com/TheHackersNews', name: 'The Hacker News', type: 'rss' },
            { url: 'https://krebsonsecurity.com/feed/', name: 'Krebs on Security', type: 'rss' },
            { url: 'https://www.bleepingcomputer.com/feed/', name: 'Bleeping Computer', type: 'rss' },
            { url: 'https://www.securityweek.com/feed/', name: 'Security Week', type: 'rss' },
            { url: 'https://threatpost.com/feed/', name: 'Threatpost', type: 'rss' },
            { url: 'https://www.darkreading.com/rss_simple.asp', name: 'Dark Reading', type: 'rss' },
            { url: 'https://www.infosecurity-magazine.com/rss/news/', name: 'Infosecurity Magazine', type: 'rss' },
            { url: 'https://www.scmagazine.com/feed/', name: 'SC Magazine', type: 'rss' },
            
            // Threat intelligence specific
            { url: 'https://www.recordedfuture.com/feed/', name: 'Recorded Future', type: 'rss' },
            { url: 'https://www.flashpoint-intel.com/blog/rss.xml', name: 'Flashpoint', type: 'rss' },
            { url: 'https://intel471.com/feed/', name: 'Intel 471', type: 'rss' },
            { url: 'https://www.crowdstrike.com/blog/feed/', name: 'CrowdStrike', type: 'rss' },
            { url: 'https://www.fireeye.com/blog/feed/', name: 'Mandiant', type: 'rss' },
            
            // Security research and conferences
            { url: 'https://www.blackhat.com/feed.xml', name: 'Black Hat', type: 'rss' },
            { url: 'https://www.rsaconference.com/Library/rss.xml', name: 'RSA Conference', type: 'rss' },
            { url: 'https://blog.malwarebytes.com/feed/', name: 'Malwarebytes Labs', type: 'rss' },
            { url: 'https://www.trendmicro.com/vinfo/us/security/news/rss.xml', name: 'Trend Micro', type: 'rss' },
            
            // Government and CERT feeds
            { url: 'https://www.cisa.gov/cybersecurity-advisories/rss.xml', name: 'CISA Advisories', type: 'rss' },
            { url: 'https://www.us-cert.gov/ncas/alerts.xml', name: 'US-CERT Alerts', type: 'rss' },
            { url: 'https://www.sans.org/rss-feeds/', name: 'SANS ISC', type: 'rss' },
            
            // Academic and research sources
            { url: 'https://arxiv.org/rss/cs.CR', name: 'arXiv Cryptography and Security', type: 'rss' },
            { url: 'https://www.usenix.org/publications/proceedings/rss.xml', name: 'USENIX Security', type: 'rss' }
        ];

        // Keywords that indicate potential threat intelligence sources
        this.threatIntelKeywords = [
            // Direct threat intelligence terms
            'threat intelligence', 'threat intel', 'cyber intelligence', 'security intelligence',
            'threat feed', 'ioc feed', 'indicator feed', 'malware feed',
            'threat data', 'cyber threat data', 'security data',
            
            // New platform/tool announcements
            'new platform', 'new tool', 'releases', 'launches', 'announces',
            'open source', 'free tool', 'security tool', 'analysis platform',
            
            // Data sources and APIs
            'api release', 'data api', 'security api', 'threat api',
            'database release', 'security database', 'malware database',
            'vulnerability database', 'exploit database',
            
            // Specific threat intelligence types
            'indicators of compromise', 'iocs', 'malware samples',
            'c2 infrastructure', 'command and control', 'botnet tracking',
            'apt tracking', 'threat actor', 'campaign tracking',
            
            // Research and analysis
            'threat research', 'malware research', 'security research',
            'breach analysis', 'incident analysis', 'forensic analysis',
            
            // Community and sharing
            'threat sharing', 'intel sharing', 'community platform',
            'collaborative platform', 'threat exchange'
        ];

        // Patterns for extracting URLs from content
        this.urlPatterns = [
            // Direct URL patterns
            /https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)/g,
            
            // GitHub repository patterns
            /github\.com\/[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+/g,
            
            // API documentation patterns
            /[a-zA-Z0-9.-]+\.(com|org|net|edu|gov)\/api/g,
            
            // Subdomain patterns for threat intel
            /[a-zA-Z0-9.-]*(?:threat|intel|security|malware|ioc|feed)[a-zA-Z0-9.-]*\.[a-zA-Z]{2,}/g
        ];

        this.processedArticles = new Set();
        this.lastUpdateTimes = new Map();
    }

    async discoverSources() {
        this.logger.info('Starting news monitoring for threat intelligence sources');
        const discoveredSources = [];

        try {
            // Process each news feed
            for (const feed of this.newsFeeds) {
                try {
                    const feedSources = await this.processFeed(feed);
                    discoveredSources.push(...feedSources);
                    
                    // Rate limiting
                    await this.sleep(1000);
                } catch (error) {
                    this.logger.error(`Failed to process feed ${feed.name}:`, error);
                }
            }

            // Additional sources from security research papers
            const researchSources = await this.monitorResearchPapers();
            discoveredSources.push(...researchSources);

            // Monitor security conferences and events
            const conferenceSources = await this.monitorConferences();
            discoveredSources.push(...conferenceSources);

            this.logger.info(`News monitoring discovered ${discoveredSources.length} sources`);
            return discoveredSources;

        } catch (error) {
            this.logger.error('News monitoring failed:', error);
            throw error;
        }
    }

    async processFeed(feed) {
        this.logger.debug(`Processing feed: ${feed.name}`);
        const sources = [];

        try {
            const response = await axios.get(feed.url, {
                timeout: this.config.requestTimeout,
                headers: {
                    'User-Agent': this.config.userAgent
                }
            });

            let articles = [];

            if (feed.type === 'rss') {
                articles = await this.parseRSSFeed(response.data, feed);
            } else {
                articles = await this.parseHTMLFeed(response.data, feed);
            }

            // Filter articles for threat intelligence content
            const relevantArticles = articles.filter(article => 
                this.isRelevantArticle(article) && 
                !this.processedArticles.has(article.id)
            );

            this.logger.debug(`Found ${relevantArticles.length} relevant articles from ${feed.name}`);

            // Extract sources from relevant articles
            for (const article of relevantArticles) {
                try {
                    const articleSources = await this.extractSourcesFromArticle(article, feed);
                    sources.push(...articleSources);
                    
                    this.processedArticles.add(article.id);
                } catch (error) {
                    this.logger.debug(`Failed to process article ${article.title}:`, error);
                }
            }

        } catch (error) {
            this.logger.error(`Failed to process feed ${feed.name}:`, error);
        }

        return sources;
    }

    async parseRSSFeed(xmlData, feed) {
        const parser = new xml2js.Parser();
        const result = await parser.parseStringPromise(xmlData);
        const articles = [];

        const items = result.rss?.channel?.[0]?.item || result.feed?.entry || [];

        for (const item of items) {
            try {
                const article = {
                    id: this.generateArticleId(item),
                    title: this.extractText(item.title),
                    description: this.extractText(item.description || item.summary),
                    link: this.extractText(item.link) || this.extractText(item.id),
                    pubDate: this.extractText(item.pubDate || item.published),
                    author: this.extractText(item.author),
                    categories: this.extractCategories(item.category),
                    source: feed.name,
                    feedUrl: feed.url
                };

                articles.push(article);
            } catch (error) {
                this.logger.debug('Failed to parse RSS item:', error);
            }
        }

        return articles.slice(0, this.config.maxArticlesPerFeed);
    }

    async parseHTMLFeed(htmlData, feed) {
        const $ = cheerio.load(htmlData);
        const articles = [];

        // Look for article patterns in HTML
        $('article, .post, .news-item, .article').each((i, element) => {
            try {
                const title = $(element).find('h1, h2, h3, .title').first().text().trim();
                const link = $(element).find('a').first().attr('href');
                const description = $(element).find('.summary, .excerpt, p').first().text().trim();

                if (title && link) {
                    articles.push({
                        id: this.generateArticleId({ title, link }),
                        title: title,
                        description: description,
                        link: this.resolveUrl(link, feed.url),
                        source: feed.name,
                        feedUrl: feed.url
                    });
                }
            } catch (error) {
                this.logger.debug('Failed to parse HTML article:', error);
            }
        });

        return articles.slice(0, this.config.maxArticlesPerFeed);
    }

    isRelevantArticle(article) {
        const content = `${article.title} ${article.description}`.toLowerCase();
        
        // Check for threat intelligence keywords
        const hasKeywords = this.threatIntelKeywords.some(keyword => 
            content.includes(keyword.toLowerCase())
        );

        // Additional relevance checks
        const hasRelevantTerms = [
            'new', 'release', 'launch', 'announce', 'open source',
            'tool', 'platform', 'api', 'database', 'feed', 'source'
        ].some(term => content.includes(term));

        return hasKeywords && hasRelevantTerms;
    }

    async extractSourcesFromArticle(article, feed) {
        const sources = [];

        try {
            // Extract from article content if available
            let fullContent = article.description || '';
            
            // Try to fetch full article content for better extraction
            if (article.link && !article.link.includes('pdf')) {
                try {
                    const articleResponse = await axios.get(article.link, {
                        timeout: this.config.requestTimeout,
                        headers: { 'User-Agent': this.config.userAgent }
                    });
                    
                    const $ = cheerio.load(articleResponse.data);
                    const articleBody = $('.content, .article-body, .post-content, .entry-content').text();
                    if (articleBody) {
                        fullContent += ' ' + articleBody;
                    }
                } catch (error) {
                    // Continue with existing content
                }
            }

            // Extract URLs from content
            const extractedUrls = this.extractUrlsFromText(fullContent);
            
            for (const url of extractedUrls) {
                if (this.isRelevantUrl(url)) {
                    sources.push({
                        url: url,
                        name: this.extractNameFromUrl(url),
                        description: `Mentioned in ${article.title} - ${feed.name}`,
                        type: 'news_mention',
                        category: this.categorizeNewsUrl(url),
                        sourceType: 'news_article',
                        metadata: {
                            articleTitle: article.title,
                            articleUrl: article.link,
                            publicationDate: article.pubDate,
                            newsSource: feed.name,
                            author: article.author,
                            categories: article.categories,
                            extractedAt: new Date().toISOString()
                        },
                        confidence: this.calculateNewsSourceConfidence(url, article, feed)
                    });
                }
            }

            // Create a source for the article itself if highly relevant
            if (this.isHighlyRelevantArticle(article)) {
                sources.push({
                    url: article.link,
                    name: article.title,
                    description: `Security news article from ${feed.name}`,
                    type: 'news_article',
                    category: 'news',
                    sourceType: 'security_news',
                    metadata: {
                        publicationDate: article.pubDate,
                        newsSource: feed.name,
                        author: article.author,
                        categories: article.categories,
                        extractedAt: new Date().toISOString()
                    },
                    confidence: 0.6
                });
            }

        } catch (error) {
            this.logger.debug(`Failed to extract sources from article ${article.title}:`, error);
        }

        return sources;
    }

    async monitorResearchPapers() {
        const sources = [];
        
        try {
            // Monitor arXiv for security research
            const arxivSources = await this.searchArxivPapers();
            sources.push(...arxivSources);
            
            // Monitor other academic sources
            const academicSources = await this.searchAcademicSources();
            sources.push(...academicSources);
            
        } catch (error) {
            this.logger.error('Failed to monitor research papers:', error);
        }
        
        return sources;
    }

    async searchArxivPapers() {
        const sources = [];
        
        try {
            const searchQuery = 'threat intelligence OR cyber intelligence OR malware analysis';
            const response = await axios.get('http://export.arxiv.org/api/query', {
                params: {
                    search_query: searchQuery,
                    start: 0,
                    max_results: 20,
                    sortBy: 'submittedDate',
                    sortOrder: 'descending'
                }
            });

            const parser = new xml2js.Parser();
            const result = await parser.parseStringPromise(response.data);
            
            if (result.feed && result.feed.entry) {
                for (const entry of result.feed.entry) {
                    try {
                        sources.push({
                            url: entry.id[0],
                            name: entry.title[0].replace(/\s+/g, ' ').trim(),
                            description: entry.summary[0].replace(/\s+/g, ' ').trim(),
                            type: 'research_paper',
                            category: 'analysis',
                            sourceType: 'academic_paper',
                            metadata: {
                                authors: entry.author ? entry.author.map(a => a.name[0]) : [],
                                publishedDate: entry.published[0],
                                updatedDate: entry.updated[0],
                                categories: entry.category ? entry.category.map(c => c.$.term) : [],
                                journal: 'arXiv',
                                extractedAt: new Date().toISOString()
                            },
                            confidence: 0.8
                        });
                    } catch (error) {
                        this.logger.debug('Failed to process arXiv entry:', error);
                    }
                }
            }
        } catch (error) {
            this.logger.error('Failed to search arXiv papers:', error);
        }
        
        return sources;
    }

    async searchAcademicSources() {
        // Placeholder for additional academic source monitoring
        // Could be expanded to include IEEE, ACM, and other academic databases
        return [];
    }

    async monitorConferences() {
        const sources = [];
        
        // Conference websites to monitor for new presentations and tools
        const conferences = [
            { name: 'Black Hat', url: 'https://www.blackhat.com/' },
            { name: 'DEF CON', url: 'https://www.defcon.org/' },
            { name: 'BSides', url: 'http://www.securitybsides.com/' },
            { name: 'RSA Conference', url: 'https://www.rsaconference.com/' }
        ];
        
        // This would require more sophisticated web scraping
        // Placeholder for conference monitoring implementation
        
        return sources;
    }

    // Utility methods

    extractUrlsFromText(text) {
        const urls = new Set();
        
        for (const pattern of this.urlPatterns) {
            const matches = text.match(pattern) || [];
            matches.forEach(url => urls.add(url));
        }
        
        return Array.from(urls);
    }

    isRelevantUrl(url) {
        const urlLower = url.toLowerCase();
        
        // Skip common non-threat-intel URLs
        const excludePatterns = [
            'twitter.com', 'facebook.com', 'linkedin.com', 'youtube.com',
            'instagram.com', 'pinterest.com', 'reddit.com'
        ];
        
        if (excludePatterns.some(pattern => urlLower.includes(pattern))) {
            return false;
        }
        
        // Include URLs with relevant patterns
        const includePatterns = [
            'threat', 'intel', 'malware', 'security', 'api', 'feed',
            'ioc', 'vulnerability', 'exploit', 'breach', 'cybersecurity',
            'github.com', '.gov', '.edu'
        ];
        
        return includePatterns.some(pattern => urlLower.includes(pattern));
    }

    categorizeNewsUrl(url) {
        const urlLower = url.toLowerCase();
        
        if (urlLower.includes('github.com')) return 'tool';
        if (urlLower.includes('api')) return 'api';
        if (urlLower.includes('.gov') || urlLower.includes('.edu')) return 'analysis';
        if (urlLower.includes('feed')) return 'api';
        
        return 'resource';
    }

    calculateNewsSourceConfidence(url, article, feed) {
        let confidence = 0.5; // Base confidence
        
        // Source reputation
        const reputableSources = [
            'krebsonsecurity', 'bleepingcomputer', 'darkreading',
            'threatpost', 'recordedfuture', 'crowdstrike', 'fireeye'
        ];
        
        if (reputableSources.some(source => feed.name.toLowerCase().includes(source))) {
            confidence += 0.2;
        }
        
        // URL quality indicators
        const urlLower = url.toLowerCase();
        if (urlLower.includes('github.com')) confidence += 0.1;
        if (urlLower.includes('.gov') || urlLower.includes('.edu')) confidence += 0.2;
        if (urlLower.includes('api') || urlLower.includes('feed')) confidence += 0.15;
        
        // Article recency
        if (article.pubDate) {
            const pubDate = new Date(article.pubDate);
            const daysDiff = (Date.now() - pubDate.getTime()) / (1000 * 60 * 60 * 24);
            if (daysDiff <= 7) confidence += 0.1;
        }
        
        return Math.min(confidence, 1.0);
    }

    isHighlyRelevantArticle(article) {
        const content = `${article.title} ${article.description}`.toLowerCase();
        
        const highValueKeywords = [
            'new threat intelligence', 'threat intel platform', 'security tool release',
            'malware database', 'ioc feed', 'threat feed', 'cybersecurity api',
            'open source security', 'threat hunting tool'
        ];
        
        return highValueKeywords.some(keyword => content.includes(keyword));
    }

    // Helper methods

    extractText(element) {
        if (!element) return '';
        if (typeof element === 'string') return element;
        if (Array.isArray(element) && element.length > 0) return element[0];
        if (element._) return element._;
        return '';
    }

    extractCategories(categories) {
        if (!categories) return [];
        if (Array.isArray(categories)) {
            return categories.map(cat => typeof cat === 'string' ? cat : cat._ || cat.$.term || '');
        }
        return [];
    }

    generateArticleId(item) {
        const title = this.extractText(item.title);
        const link = this.extractText(item.link || item.id);
        return Buffer.from(`${title}-${link}`).toString('base64').substring(0, 32);
    }

    resolveUrl(url, baseUrl) {
        try {
            return new URL(url, baseUrl).toString();
        } catch {
            return url;
        }
    }

    extractNameFromUrl(url) {
        try {
            const parsedUrl = new URL(url);
            return parsedUrl.hostname.replace('www.', '');
        } catch {
            return url;
        }
    }

    async sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    // Public methods for external control

    addNewsFeed(feed) {
        this.newsFeeds.push(feed);
    }

    getProcessedArticlesCount() {
        return this.processedArticles.size;
    }

    clearProcessedArticles() {
        this.processedArticles.clear();
        this.lastUpdateTimes.clear();
    }
}

export { NewsMonitor };