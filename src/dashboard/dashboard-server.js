import express from 'express';
import { GlobalIncidentMapper } from './global-incident-mapper.js';
import { readFileSync } from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const app = express();
const port = process.env.DASHBOARD_PORT || 3001;

app.use(express.static(join(__dirname, 'static')));
app.use(express.json());

const mapper = new GlobalIncidentMapper();

app.get('/api/global-map', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const mapData = await mapper.buildGlobalMap();
    res.json(mapData);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/global-map/geojson', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const geoData = await mapper.exportMapData('geojson');
    res.json(geoData);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/threat-actors/hotspots', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const mapData = await mapper.buildGlobalMap();
    res.json(mapData.threatActorHotspots);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/industries/distribution', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const mapData = await mapper.buildGlobalMap();
    res.json(mapData.industryDistribution);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/timeline', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const mapData = await mapper.buildGlobalMap();
    res.json(mapData.timelineData);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/risk-map', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const mapData = await mapper.buildGlobalMap();
    res.json(mapData.riskMap);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// New threat landscape monitoring endpoints
app.get('/api/threat-landscape/recent', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const recentThreats = await mapper.getRecentThreats();
    res.json(recentThreats);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/threat-landscape/trending', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const trendingThreats = await mapper.getTrendingThreats();
    res.json(trendingThreats);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/threat-landscape/active-campaigns', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const activeCampaigns = await mapper.getActiveCampaigns();
    res.json(activeCampaigns);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/threat-landscape/statistics', async (req, res) => {
  try {
    if (!mapper.initialized) {
      await mapper.initialize();
    }
    
    const statistics = await mapper.getThreatStatistics();
    res.json(statistics);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/', (req, res) => {
  const html = readFileSync(join(__dirname, 'static/index.html'), 'utf8');
  res.send(html);
});

async function startServer() {
  try {
    console.log('🌍 Initializing Global Incident Mapping Dashboard...');
    
    // Load environment variables
    const envLocalPath = join(__dirname, '../../.env.local');
    dotenv.config({ path: envLocalPath });
    
    await mapper.initialize();
    
    app.listen(port, () => {
      console.log(`🚀 Dashboard running at http://localhost:${port}`);
      console.log('📍 Available endpoints:');
      console.log('  GET /api/global-map - Complete global incident map');
      console.log('  GET /api/global-map/geojson - GeoJSON format');
      console.log('  GET /api/threat-actors/hotspots - Threat actor hotspots');
      console.log('  GET /api/industries/distribution - Industry distribution');
      console.log('  GET /api/timeline - Incident timeline');
      console.log('  GET /api/risk-map - Country risk levels');
    });
    
  } catch (error) {
    console.error('❌ Failed to start dashboard server:', error.message);
    process.exit(1);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  startServer();
}

export { app, startServer };