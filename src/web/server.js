import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { VictimTracker } from '../discovery/victim-tracker.js';
import { IoCCollector } from '../ioc/collector.js';
import { AnalyticsEngine } from '../analytics/analytics-engine.js';
import { logger } from '../utils/logger.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export class DolonWebServer {
  constructor(config = {}) {
    this.config = config;
    this.app = express();
    this.port = config.port || 3000;
    this.victimTracker = new VictimTracker(config);
    this.iocCollector = new IoCCollector(config);
    this.analytics = new AnalyticsEngine(config);
  }

  async initialize() {
    // Initialize data components
    await this.victimTracker.initialize();
    await this.iocCollector.initialize();
    await this.analytics.initialize();

    // Middleware
    this.app.use(express.json());
    this.app.use(express.static(path.join(__dirname, 'public')));
    this.app.use('/api', this.createAPIRoutes());

    // Main dashboard route
    this.app.get('/', (req, res) => {
      res.sendFile(path.join(__dirname, 'public', 'index.html'));
    });

    logger.info('Dolon web server initialized');
  }

  createAPIRoutes() {
    const router = express.Router();

    // Dashboard data endpoints
    router.get('/dashboard/summary', async (req, res) => {
      try {
        const victims = Array.from(this.victimTracker.victims.values());
        const iocs = Array.from(this.iocCollector.iocDatabase.values());
        
        const summary = {
          totalVictims: victims.length,
          totalIoCs: iocs.length,
          recentVictims: victims.slice(-10),
          topThreatGroups: this.getTopThreatGroups(victims),
          industryBreakdown: this.getIndustryBreakdown(victims),
          geographicDistribution: this.getGeographicDistribution(victims),
          recentIoCs: iocs.slice(-20),
          lastUpdated: new Date().toISOString()
        };

        res.json(summary);
      } catch (error) {
        logger.error('Error generating dashboard summary:', error);
        res.status(500).json({ error: 'Internal server error' });
      }
    });

    // Global map data endpoint
    router.get('/dashboard/map-data', async (req, res) => {
      try {
        const victims = Array.from(this.victimTracker.victims.values());
        
        // Convert victims to map markers
        const markers = victims.map(victim => ({
          id: victim.id,
          company: victim.companyName,
          lat: this.getLatitude(victim.country, victim.location),
          lng: this.getLongitude(victim.country, victim.location),
          country: victim.country,
          industry: victim.industry,
          threatGroup: victim.threatGroup,
          discoveryDate: victim.discoveredDate,
          severity: this.calculateSeverity(victim),
          description: victim.description || '',
          source: victim.source
        })).filter(marker => marker.lat && marker.lng);

        res.json({
          markers,
          stats: {
            total: markers.length,
            byCountry: this.groupBy(markers, 'country'),
            byIndustry: this.groupBy(markers, 'industry'),
            bySeverity: this.groupBy(markers, 'severity')
          }
        });
      } catch (error) {
        logger.error('Error generating map data:', error);
        res.status(500).json({ error: 'Internal server error' });
      }
    });

    // Search endpoint
    router.get('/search/incidents', async (req, res) => {
      try {
        const { query, industry, country, threatGroup, startDate, endDate } = req.query;
        const victims = Array.from(this.victimTracker.victims.values());
        
        let results = victims;

        // Apply filters
        if (query) {
          const searchTerm = query.toLowerCase();
          results = results.filter(v => 
            v.companyName.toLowerCase().includes(searchTerm) ||
            (v.description && v.description.toLowerCase().includes(searchTerm))
          );
        }

        if (industry) {
          results = results.filter(v => v.industry === industry);
        }

        if (country) {
          results = results.filter(v => v.country === country);
        }

        if (threatGroup) {
          results = results.filter(v => v.threatGroup === threatGroup);
        }

        if (startDate || endDate) {
          results = results.filter(v => {
            const date = new Date(v.discoveredDate);
            if (startDate && date < new Date(startDate)) return false;
            if (endDate && date > new Date(endDate)) return false;
            return true;
          });
        }

        res.json({
          results: results.slice(0, 100), // Limit results
          total: results.length,
          filters: {
            industries: [...new Set(victims.map(v => v.industry))],
            countries: [...new Set(victims.map(v => v.country))],
            threatGroups: [...new Set(victims.map(v => v.threatGroup))]
          }
        });
      } catch (error) {
        logger.error('Error in search:', error);
        res.status(500).json({ error: 'Internal server error' });
      }
    });

    // IoC endpoints
    router.get('/iocs/recent', async (req, res) => {
      try {
        const iocs = Array.from(this.iocCollector.iocDatabase.values());
        const recent = iocs
          .sort((a, b) => new Date(b.metadata.created) - new Date(a.metadata.created))
          .slice(0, 50);

        res.json(recent);
      } catch (error) {
        logger.error('Error fetching recent IoCs:', error);
        res.status(500).json({ error: 'Internal server error' });
      }
    });

    // Statistics endpoint
    router.get('/stats', async (req, res) => {
      try {
        const victims = Array.from(this.victimTracker.victims.values());
        const iocs = Array.from(this.iocCollector.iocDatabase.values());

        res.json({
          victims: {
            total: victims.length,
            byIndustry: this.groupBy(victims, 'industry'),
            byCountry: this.groupBy(victims, 'country'),
            byThreatGroup: this.groupBy(victims, 'threatGroup'),
            bySource: this.groupBy(victims, 'source')
          },
          iocs: {
            total: iocs.length,
            byType: this.groupBy(iocs, 'type'),
            byCategory: this.groupBy(iocs, 'category'),
            bySource: this.groupBy(iocs.map(i => ({ source: i.metadata.source })), 'source')
          }
        });
      } catch (error) {
        logger.error('Error generating statistics:', error);
        res.status(500).json({ error: 'Internal server error' });
      }
    });

    return router;
  }

  // Helper methods
  getTopThreatGroups(victims) {
    const groups = {};
    victims.forEach(v => {
      groups[v.threatGroup] = (groups[v.threatGroup] || 0) + 1;
    });
    return Object.entries(groups)
      .sort(([,a], [,b]) => b - a)
      .slice(0, 10)
      .map(([group, count]) => ({ group, count }));
  }

  getIndustryBreakdown(victims) {
    return this.groupBy(victims, 'industry');
  }

  getGeographicDistribution(victims) {
    return this.groupBy(victims, 'country');
  }

  groupBy(array, key) {
    return array.reduce((result, item) => {
      const groupKey = item[key] || 'unknown';
      result[groupKey] = (result[groupKey] || 0) + 1;
      return result;
    }, {});
  }

  // Simple coordinate mapping - would be enhanced with real geocoding
  getLatitude(country, location) {
    const coords = this.getCoordinates(country);
    return coords ? coords.lat : null;
  }

  getLongitude(country, location) {
    const coords = this.getCoordinates(country);
    return coords ? coords.lng : null;
  }

  getCoordinates(country) {
    const countryCoords = {
      'USA': { lat: 39.8283, lng: -98.5795 },
      'US': { lat: 39.8283, lng: -98.5795 },
      'Canada': { lat: 56.1304, lng: -106.3468 },
      'UK': { lat: 55.3781, lng: -3.4360 },
      'Germany': { lat: 51.1657, lng: 10.4515 },
      'France': { lat: 46.2276, lng: 2.2137 },
      'Australia': { lat: -25.2744, lng: 133.7751 },
      'Japan': { lat: 36.2048, lng: 138.2529 }
    };
    return countryCoords[country] || null;
  }

  calculateSeverity(victim) {
    // Simple severity calculation - would be enhanced with more factors
    const industryWeight = {
      'healthcare': 3,
      'financial': 3,
      'government': 3,
      'education': 2,
      'manufacturing': 2,
      'technology': 2,
      'unknown': 1
    };

    const weight = industryWeight[victim.industry] || 1;
    
    if (weight >= 3) return 'critical';
    if (weight >= 2) return 'high';
    return 'medium';
  }

  async start() {
    return new Promise((resolve) => {
      this.app.listen(this.port, () => {
        logger.info(`Dolon Dashboard running at http://localhost:${this.port}`);
        console.log(`\n🌍 DOLON THREAT INTELLIGENCE DASHBOARD`);
        console.log(`📊 Access your dashboard at: http://localhost:${this.port}`);
        console.log(`🔧 API endpoints available at: http://localhost:${this.port}/api/`);
        resolve();
      });
    });
  }
}

// CLI integration
if (import.meta.url === `file://${process.argv[1]}`) {
  const server = new DolonWebServer();
  await server.initialize();
  await server.start();
}