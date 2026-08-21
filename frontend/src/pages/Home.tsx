import React, { useState, useEffect } from 'react';
import { Shield, AlertTriangle, Play, Loader, Search, RefreshCw, CheckCircle } from 'lucide-react';
import { AnalysisResult } from '../types/analysis';
import { fetchHistory } from '../api/analysisApi';

interface HomeProps {
  onStartScan: (url: string) => void;
  onViewScan: (result: AnalysisResult) => void;
}

export default function Home({ onStartScan, onViewScan }: HomeProps) {
  const [urlInput, setUrlInput] = useState('');
  const [history, setHistory] = useState<AnalysisResult[]>([]);
  const [loadingStats, setLoadingStats] = useState(true);
  const [showDemoOptions, setShowDemoOptions] = useState(false);

  useEffect(() => {
    async function loadData() {
      try {
        const data = await fetchHistory();
        setHistory(data);
      } catch (err) {
        console.error('Failed to load scan history for dashboard stats', err);
      } finally {
        setLoadingStats(false);
      }
    }
    loadData();
  }, []);

  const handleScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (urlInput.trim()) {
      onStartScan(urlInput.trim());
    }
  };

  // Compute metrics from history
  const totalScans = history.length;
  const threatsDetected = history.filter(h => h.risk_level === 'HIGH' || h.risk_level === 'CRITICAL').length;
  const criticalThreats = history.filter(h => h.risk_level === 'CRITICAL').length;
  const averageRisk = totalScans > 0 
    ? Math.round(history.reduce((sum, h) => sum + h.final_risk_score, 0) / totalScans) 
    : 0;

  const demoCases = [
    {
      name: "Google Lookalike",
      url: "http://secure-google-login-verification.com/login.html",
      description: "Fake Google sign-in layout with 3 hyphens & credential stealing form."
    },
    {
      name: "PayPal Security Check",
      url: "http://paypal-security-update.net/login.php",
      description: "Fake PayPal log-in screen using HTTP protocol & brand mismatch."
    }
  ];

  return (
    <div className="space-y-8 max-w-6xl mx-auto">
      {/* Hero Section */}
      <div className="text-center py-10 space-y-4">
        <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-950/40 border border-cyan-800/30 text-cyan-400 text-xs font-semibold tracking-wider uppercase mb-2">
          <Shield className="w-3.5 h-3.5" /> PhishGuard AI Core Engine v1.0
        </div>
        <h1 className="text-4xl md:text-5xl font-extrabold tracking-tight bg-clip-text text-transparent bg-gradient-to-r from-white via-zinc-200 to-zinc-400">
          AI-Powered Phishing Detection
        </h1>
        <p className="text-zinc-400 max-w-xl mx-auto text-base">
          Analyze websites in real time using structural, visual, and URL reputation intelligence.
        </p>

        {/* Scan Input */}
        <div className="max-w-2xl mx-auto pt-6">
          <form onSubmit={handleScanSubmit} className="relative flex items-center p-1 rounded-xl bg-zinc-900/80 border border-zinc-800 focus-within:border-cyan-500/50 shadow-lg">
            <Search className="w-5 h-5 text-zinc-500 ml-3" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Enter a website URL (e.g., https://example.com)..."
              className="w-full bg-transparent border-0 px-3 py-3 text-zinc-100 placeholder-zinc-500 focus:outline-none focus:ring-0 text-sm"
            />
            <div className="flex gap-2 mr-1">
              <button
                type="button"
                onClick={() => setShowDemoOptions(!showDemoOptions)}
                className="px-4 py-2 text-xs font-medium text-zinc-300 bg-zinc-800/50 hover:bg-zinc-800 rounded-lg border border-zinc-700 transition"
              >
                Try Demo
              </button>
              <button
                type="submit"
                className="px-5 py-2.5 text-xs font-bold text-black bg-gradient-to-r from-cyan-400 to-cyan-500 hover:from-cyan-300 hover:to-cyan-400 rounded-lg shadow-md transition"
              >
                Analyze Website
              </button>
            </div>
          </form>

          {/* Demo Dropdown */}
          {showDemoOptions && (
            <div className="absolute left-1/2 transform -translate-x-1/2 mt-2 w-full max-w-lg p-4 rounded-xl glass-card border border-zinc-800 shadow-2xl z-50 text-left space-y-3">
              <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-widest flex items-center gap-1.5">
                <Play className="w-3 h-3" /> Select a Safe Offline Demo Case
              </h3>
              <p className="text-xs text-zinc-500">
                These safe lookalike targets trigger the actual BeautifulSoup parsers and Pillow vision engines on our local dataset.
              </p>
              <div className="grid gap-2 pt-1">
                {demoCases.map((d, i) => (
                  <button
                    key={i}
                    onClick={() => {
                      onStartScan(d.url);
                      setShowDemoOptions(false);
                    }}
                    className="p-3 rounded-lg bg-zinc-950/60 hover:bg-zinc-800/60 border border-zinc-900 hover:border-cyan-500/20 text-left transition flex items-start justify-between"
                  >
                    <div className="space-y-1">
                      <div className="text-xs font-semibold text-zinc-200">{d.name}</div>
                      <div className="text-[10px] text-zinc-500 truncate max-w-xs">{d.url}</div>
                      <div className="text-[10px] text-zinc-400">{d.description}</div>
                    </div>
                    <div className="text-[10px] px-2 py-0.5 rounded bg-cyan-950/40 text-cyan-400 border border-cyan-800/30 uppercase tracking-widest font-semibold font-mono">
                      Run ML
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Overview Stat Cards */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-5 rounded-xl glass-card space-y-1 border border-zinc-800/80">
          <div className="text-xs font-medium text-zinc-400">Total Scans</div>
          <div className="text-2xl font-bold font-mono tracking-tight text-white">
            {loadingStats ? <Loader className="w-5 h-5 animate-spin text-zinc-500" /> : totalScans}
          </div>
          <div className="text-[10px] text-zinc-500 font-mono">Real-time counts</div>
        </div>

        <div className="p-5 rounded-xl glass-card space-y-1 border border-zinc-800/80">
          <div className="text-xs font-medium text-zinc-400">Threats Detected</div>
          <div className="text-2xl font-bold font-mono tracking-tight text-amber-500">
            {loadingStats ? <Loader className="w-5 h-5 animate-spin text-zinc-500" /> : threatsDetected}
          </div>
          <div className="text-[10px] text-zinc-500 font-mono">Risk Level &gt;= HIGH</div>
        </div>

        <div className="p-5 rounded-xl glass-card space-y-1 border border-zinc-800/80">
          <div className="text-xs font-medium text-zinc-400">Critical Threats</div>
          <div className="text-2xl font-bold font-mono tracking-tight text-red-500">
            {loadingStats ? <Loader className="w-5 h-5 animate-spin text-zinc-500" /> : criticalThreats}
          </div>
          <div className="text-[10px] text-zinc-500 font-mono">Risk Level = CRITICAL</div>
        </div>

        <div className="p-5 rounded-xl glass-card space-y-1 border border-zinc-800/80">
          <div className="text-xs font-medium text-zinc-400">Average Risk Score</div>
          <div className="text-2xl font-bold font-mono tracking-tight text-cyan-400">
            {loadingStats ? <Loader className="w-5 h-5 animate-spin text-zinc-500" /> : `${averageRisk}%`}
          </div>
          <div className="text-[10px] text-zinc-500 font-mono">Aggregate threat weights</div>
        </div>
      </div>

      {/* Recent Threats Table */}
      <div className="p-6 rounded-xl glass-card border border-zinc-800/80">
        <div className="flex justify-between items-center mb-4">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
            Recent Scans & Threat Incidents
          </h2>
          <span className="text-[10px] text-cyan-400 bg-cyan-950/40 px-2 py-0.5 rounded border border-cyan-800/30 font-mono font-bold uppercase tracking-wider">
            Connected to ML Engine
          </span>
        </div>

        {loadingStats ? (
          <div className="py-20 flex flex-col justify-center items-center gap-2">
            <Loader className="w-8 h-8 animate-spin text-cyan-400" />
            <div className="text-xs text-zinc-500">Loading scan history...</div>
          </div>
        ) : history.length === 0 ? (
          <div className="py-16 text-center space-y-2 border border-dashed border-zinc-800 rounded-lg">
            <CheckCircle className="w-10 h-10 text-zinc-600 mx-auto" />
            <div className="text-sm text-zinc-300 font-medium">No threats detected yet</div>
            <p className="text-xs text-zinc-500 max-w-sm mx-auto">
              Scan history is currently empty. Run a website threat scan or load a demo to populate findings.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-zinc-800 text-zinc-500 uppercase tracking-widest text-[10px] font-bold">
                  <th className="pb-3 pl-2">Target / URL</th>
                  <th className="pb-3">Impersonated Brand</th>
                  <th className="pb-3">Risk Score</th>
                  <th className="pb-3">Threat Level</th>
                  <th className="pb-3 text-right pr-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-900">
                {history.slice(0, 5).map((row, index) => {
                  const isCritical = row.risk_level === 'CRITICAL';
                  const isHigh = row.risk_level === 'HIGH';
                  const isMedium = row.risk_level === 'MEDIUM';
                  
                  let riskColor = "text-emerald-400 bg-emerald-950/30 border-emerald-900/50";
                  if (isCritical) riskColor = "text-red-400 bg-red-950/30 border-red-900/50";
                  else if (isHigh) riskColor = "text-orange-400 bg-orange-950/30 border-orange-900/50";
                  else if (isMedium) riskColor = "text-amber-400 bg-amber-950/30 border-amber-900/50";

                  return (
                    <tr key={index} className="hover:bg-zinc-800/30 transition group">
                      <td className="py-3.5 pl-2 font-mono font-medium text-zinc-300">
                        <div className="font-semibold text-zinc-200">{row.target}</div>
                        <div className="text-[10px] text-zinc-500 truncate max-w-xs">{row.url}</div>
                      </td>
                      <td className="py-3.5 font-semibold text-zinc-300 capitalize">
                        {row.brand_match === "none" ? (
                          <span className="text-zinc-500 font-normal">None Detected</span>
                        ) : (
                          row.brand_match
                        )}
                      </td>
                      <td className="py-3.5 font-bold font-mono text-zinc-200">
                        {row.final_risk_score}%
                      </td>
                      <td className="py-3.5">
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold tracking-wider ${riskColor}`}>
                          {row.risk_level}
                        </span>
                      </td>
                      <td className="py-3.5 text-right pr-2">
                        <button
                          onClick={() => onViewScan(row)}
                          className="px-3 py-1 bg-zinc-800 hover:bg-cyan-500 hover:text-black font-semibold rounded text-[10px] transition"
                        >
                          View Report
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
