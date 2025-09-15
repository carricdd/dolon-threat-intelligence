# Resources Directory

This directory contains threat intelligence resources for analysis.

## Structure

- `raw/` - Place your threat intelligence files here (md, json, csv)
- `processed/` - Files moved here after processing

## Supported Formats

- **Markdown (.md)** - Structured threat intelligence reports
- **JSON (.json)** - Structured data feeds (STIX/TAXII compatible)  
- **CSV (.csv)** - Tabular threat data

## Usage

1. Place your threat intelligence files in the `raw/` directory
2. Run `npm start process` to analyze the files
3. Processed files will be moved to `processed/` directory
4. Analysis results will be available in `data/analytics/`