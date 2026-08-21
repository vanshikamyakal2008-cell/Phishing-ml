import React, { useState, useEffect } from 'react';
import { Shield, AlertTriangle, CheckCircle, Search, HelpCircle, ArrowRight, ExternalLink } from 'lucide-react';
import { AnalysisResult } from '../types/analysis';
import { runAnalysis } from '../api/analysisApi';

interface WebsiteAnalysisProps {
  initialScanUrl: string | null;
  onScanComplete: () => void;
}

export default function WebsiteAnalysis({ initialScanUrl, onScanComplete }: WebsiteAnalysisProps) {
  const [urlInput, setUrlInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [currentStep, setCurrentStep] = useState(0);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const scanSteps = [
    "Analyzing URL string heuristics...",
    "Checking website DOM structure...",
    "Analyzing visual layout appearance...",
    "Comparing page signatures with trusted reference brands...",
    "Running weights through Risk Engine...",
    "Generating cybersecurity threat report..."
  ];

  // Run initial scan if navigated from Home/Demo
  useEffect(() => {
    if (initialScanUrl) {
      setUrlInput(initialScanUrl);
      executeScan(initialScanUrl);
    }
  }, [initialScanUrl]);

  // Handle scanning step animation
  useEffect(() => {
    let interval: NodeJS.Timeout;
    if (scanning) {
      interval = setInterval(() => {
        setCurrentStep((prev) => {
          if (prev < scanSteps.length - 1) {
            return prev + 1;
          }
          return prev;
        });
      }, 700);
    } else {
      setCurrentStep(0);
    }
    return () => clearInterval(interval);
  }, [scanning]);

  const executeScan = async (targetUrl: string) => {
    setScanning(true);
    setResult(null);
    setError(null);
    setCurrentStep(0);

    try {
      const data = await runAnalysis(targetUrl);
      setResult(data);
      onScanComplete();
    } catch (err: any) {
      setError(err.message || "Failed to complete threat analysis. Verify that the ML backend server is running.");
    } finally {
      setScanning(false);
    }
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (urlInput.trim()) {
      executeScan(urlInput.trim());
    }
  };

  // UI Helpers
  const getRiskColors = (score: number) => {
    if (score <= 30) return { border: "border-emerald-500/30", text: "text-emerald-400", bg: "bg-emerald-950/20", glow: "shadow-emerald-500/10" };
    if (score <= 60) return { border: "border-amber-500/30", text: "text-amber-400", bg: "bg-amber-950/20", glow: "shadow-amber-500/10" };
    if (score <= 80) return { border: "border-orange-500/30", text: "text-orange-400", bg: "bg-orange-950/20", glow: "shadow-orange-500/10" };
    return { border: "border-red-500/30", text: "text-red-400", bg: "bg-red-950/20", glow: "shadow-red-500/10" };
  };

  const isDemo = result?.is_demo_case === true;
  const risk = result ? getRiskColors(result.final_risk_score) : null;

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Title */}
      <div>
        <h1 className="text-xl font-bold uppercase tracking-widest text-zinc-300">
          Website Threat Analyzer
        </h1>
        <p className="text-xs text-zinc-500">
          Examine structural layout, screenshot layouts, and URL indicators for lookalike brand replication.
        </p>
      </div>

      {/* Input bar */}
      <div className="p-4 rounded-xl glass-card border border-zinc-800/80">
        <form onSubmit={handleFormSubmit} className="flex gap-3">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            disabled={scanning}
            placeholder="Enter URL to inspect (e.g. http://secure-google-login-verification.com/login.html)"
            className="w-full bg-zinc-950/60 border border-zinc-800 focus:border-cyan-500/50 rounded-lg px-4 py-2.5 text-zinc-100 text-sm focus:outline-none focus:ring-0 placeholder-zinc-600 disabled:opacity-50"
          />
          <button
            type="submit"
            disabled={scanning || !urlInput.trim()}
            className="px-6 py-2.5 bg-cyan-500 hover:bg-cyan-400 disabled:bg-zinc-800 text-black font-bold rounded-lg text-xs tracking-wider uppercase transition shadow-lg disabled:text-zinc-600 disabled:cursor-not-allowed"
          >
            {scanning ? "Analyzing..." : "Scan Website"}
          </button>
        </form>
      </div>

      {/* Scanning loading state */}
      {scanning && (
        <div className="p-8 rounded-xl glass-card border border-cyan-500/15 bg-zinc-950/40 text-center space-y-6 animate-pulse">
          <div className="relative w-16 h-16 mx-auto flex items-center justify-center">
            <div className="absolute inset-0 rounded-full border-2 border-cyan-500/20"></div>
            <div className="absolute inset-0 rounded-full border-t-2 border-cyan-400 animate-spin"></div>
            <Shield className="w-6 h-6 text-cyan-400" />
          </div>
          
          <div className="space-y-2">
            <h3 className="text-sm font-semibold text-zinc-200">ML Pipeline Processing</h3>
            <div className="text-xs font-mono text-cyan-400 glow-text-cyan">{scanSteps[currentStep]}</div>
          </div>
          
          {/* Progress Indicator */}
          <div className="max-w-md mx-auto flex justify-between gap-1">
            {scanSteps.map((_, i) => (
              <div
                key={i}
                className={`h-1 flex-1 rounded transition-colors duration-300 ${
                  i <= currentStep ? "bg-cyan-500" : "bg-zinc-800"
                }`}
              />
            ))}
          </div>
        </div>
      )}

      {/* Error state */}
      {error && (
        <div className="p-5 rounded-xl border border-red-500/20 bg-red-950/10 text-red-400 flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 flex-shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h3 className="text-sm font-bold uppercase tracking-wider">Analysis Failure</h3>
            <p className="text-xs text-red-300/80">{error}</p>
          </div>
        </div>
      )}

      {/* Analysis Results Display */}
      {result && !scanning && risk && (
        <div className="space-y-6">
          {/* Top Panel: Score Widget & Impersonation Brand */}
          <div className="grid md:grid-cols-3 gap-6">
            {/* radial / circular score chart */}
            <div className={`p-6 rounded-xl glass-card border ${risk.border} ${risk.bg} flex flex-col items-center justify-center text-center shadow-lg relative overflow-hidden`}>
              <div className="absolute top-0 right-0 w-24 h-24 bg-gradient-to-br from-transparent to-white/5 opacity-20 transform rotate-45"></div>
              
              {/* Circular score gauge */}
              <div className="relative w-28 h-28 flex items-center justify-center">
                <svg className="w-full h-full transform -rotate-90">
                  {/* Background Track */}
                  <circle
                    cx="56"
                    cy="56"
                    r="48"
                    className="stroke-zinc-800"
                    strokeWidth="8"
                    fill="transparent"
                  />
                  {/* Progress Line */}
                  <circle
                    cx="56"
                    cy="56"
                    r="48"
                    className={
                      result.risk_level === 'CRITICAL' ? 'stroke-red-500' :
                      result.risk_level === 'HIGH' ? 'stroke-orange-500' :
                      result.risk_level === 'MEDIUM' ? 'stroke-amber-500' : 'stroke-emerald-500'
                    }
                    strokeWidth="8"
                    fill="transparent"
                    strokeDasharray={301.6}
                    strokeDashoffset={301.6 - (301.6 * result.final_risk_score) / 100}
                    strokeLinecap="round"
                  />
                </svg>
                
                {/* Score text inside */}
                <div className="absolute text-center">
                  <span className="text-2xl font-bold font-mono text-white">{result.final_risk_score}%</span>
                </div>
              </div>

              <div className="mt-4 space-y-1">
                <h3 className={`text-sm font-bold tracking-widest uppercase ${risk.text}`}>{result.risk_level} RISK</h3>
                <p className="text-[10px] text-zinc-500 font-mono">Aggregated PhishGuard Score</p>
              </div>
            </div>

            {/* Impersonated Brand Summary Card */}
            <div className="md:col-span-2 p-6 rounded-xl glass-card border border-zinc-800/80 flex flex-col justify-between">
              <div className="space-y-2">
                <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-500">Most Likely Impersonated Brand</h3>
                <div className="flex items-center gap-3">
                  <div className="w-10 h-10 rounded-lg bg-zinc-800 flex items-center justify-center font-bold text-lg text-white border border-zinc-700 capitalize">
                    {result.brand_match.charAt(0)}
                  </div>
                  <div>
                    <h2 className="text-xl font-bold text-white capitalize">{result.brand_match === "none" ? "No Target Brand Detected" : result.brand_match}</h2>
                    <p className="text-xs text-zinc-500">
                      {result.brand_match === "none" 
                        ? "The site does not appear to imitate google, paypal, or microsoft." 
                        : `Detected brand lookalike features corresponding to ${result.brand_match.toUpperCase()} layouts.`}
                    </p>
                  </div>
                </div>
              </div>

              {/* Confidence scores list */}
              <div className="mt-4 border-t border-zinc-800/60 pt-4 grid grid-cols-3 gap-2">
                <div className="space-y-1">
                  <span className="text-[10px] text-zinc-500 uppercase tracking-wider block">HTML Match</span>
                  <span className="text-xs font-mono font-semibold text-zinc-300">{(result.html_similarity * 100).toFixed(2)}%</span>
                </div>
                <div className="space-y-1">
                  <span className="text-[10px] text-zinc-500 uppercase tracking-wider block">Visual Match</span>
                  <span className="text-xs font-mono font-semibold text-zinc-300">{(result.visual_similarity * 100).toFixed(2)}%</span>
                </div>
                <div className="space-y-1">
                  <span className="text-[10px] text-zinc-500 uppercase tracking-wider block">URL Risk</span>
                  <span className="text-xs font-mono font-semibold text-zinc-300">{(result.url_risk * 100).toFixed(2)}%</span>
                </div>
              </div>
            </div>
          </div>

          {/* Breakdown of individual scores */}
          <div className="grid md:grid-cols-3 gap-4">
            {/* HTML breakdown */}
            <div className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-3">
              <h4 className="text-xs font-bold uppercase tracking-wider text-zinc-500">HTML Structure Analysis</h4>
              <div className="flex items-baseline justify-between">
                <div className="text-2xl font-bold font-mono text-zinc-200">{(result.html_similarity * 100).toFixed(1)}%</div>
                <div className="text-[10px] text-zinc-500 uppercase">Similarity</div>
              </div>
              <div className="h-1.5 w-full bg-zinc-900 rounded overflow-hidden">
                <div className="h-full bg-cyan-500 rounded" style={{ width: `${result.html_similarity * 100}%` }}></div>
              </div>
              <p className="text-[10px] text-zinc-500 leading-relaxed">
                Evaluates cosine similarity of HTML element tags sequences against trusted databases.
              </p>
            </div>

            {/* Visual breakdown */}
            <div className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-3">
              <h4 className="text-xs font-bold uppercase tracking-wider text-zinc-500">Visual Layout Analysis</h4>
              <div className="flex items-baseline justify-between">
                <div className="text-2xl font-bold font-mono text-zinc-200">{(result.visual_similarity * 100).toFixed(1)}%</div>
                <div className="text-[10px] text-zinc-500 uppercase">Similarity</div>
              </div>
              <div className="h-1.5 w-full bg-zinc-900 rounded overflow-hidden">
                <div className="h-full bg-cyan-500 rounded" style={{ width: `${result.visual_similarity * 100}%` }}></div>
              </div>
              <p className="text-[10px] text-zinc-500 leading-relaxed">
                Compares pixel layouts using Root Mean Squared Error (RMSE) of screenshot structures.
              </p>
            </div>

            {/* URL breakdown */}
            <div className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-3">
              <h4 className="text-xs font-bold uppercase tracking-wider text-zinc-500">URL Heuristics Risk</h4>
              <div className="flex items-baseline justify-between">
                <div className="text-2xl font-bold font-mono text-zinc-200">{(result.url_risk * 100).toFixed(1)}%</div>
                <div className="text-[10px] text-zinc-500 uppercase">Risk Level</div>
              </div>
              <div className="h-1.5 w-full bg-zinc-900 rounded overflow-hidden">
                <div className="h-full bg-red-500 rounded" style={{ width: `${result.url_risk * 100}%` }}></div>
              </div>
              <p className="text-[10px] text-zinc-500 leading-relaxed">
                Inspects dots, subdomains, SSL presence, typosquatting keywords, and special character tricks.
              </p>
            </div>
          </div>

          {/* Explanation dynamic reasons list */}
          <div className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-400">Why was this flagged?</h3>
            <div className="grid md:grid-cols-2 gap-3 text-xs">
              {result.html_similarity > 0.85 && (
                <div className="flex items-start gap-2 text-zinc-300">
                  <CheckCircle className="w-4 h-4 text-red-500 mt-0.5 flex-shrink-0" />
                  <span>Strong HTML structure similarity detected (matches trusted template signature).</span>
                </div>
              )}
              {result.visual_similarity > 0.85 && (
                <div className="flex items-start gap-2 text-zinc-300">
                  <CheckCircle className="w-4 h-4 text-red-500 mt-0.5 flex-shrink-0" />
                  <span>Strong visual layout similarity matching brand style attributes.</span>
                </div>
              )}
              {result.brand_match !== 'none' && (
                <div className="flex items-start gap-2 text-zinc-300">
                  <CheckCircle className="w-4 h-4 text-red-500 mt-0.5 flex-shrink-0" />
                  <span>Branding cues match legitimate <strong className="capitalize">{result.brand_match}</strong> layout.</span>
                </div>
              )}
              {result.url_risk > 0.25 && (
                <div className="flex items-start gap-2 text-zinc-300">
                  <CheckCircle className="w-4 h-4 text-amber-500 mt-0.5 flex-shrink-0" />
                  <span>URL score indicates anomalous domain construction indicators.</span>
                </div>
              )}
              {result.triggered_signals && result.triggered_signals.length > 0 ? (
                result.triggered_signals.map((sig, idx) => (
                  <div key={idx} className="flex items-start gap-2 text-zinc-400">
                    <AlertTriangle className="w-4 h-4 text-red-400/80 mt-0.5 flex-shrink-0" />
                    <span>Triggered Signal: {sig}</span>
                  </div>
                ))
              ) : (
                <div className="flex items-start gap-2 text-zinc-500">
                  <CheckCircle className="w-4 h-4 text-emerald-500 mt-0.5 flex-shrink-0" />
                  <span>No severe URL heuristic markers triggered.</span>
                </div>
              )}
            </div>
          </div>

          {/* Side-by-side Screenshot Comparison */}
          <div className="p-6 rounded-xl glass-card border border-zinc-800/80 space-y-4">
            <div className="flex justify-between items-center">
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-300">Side-by-Side Visual Comparison</h3>
              {isDemo && (
                <span className="text-[9px] px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-zinc-400 font-mono font-semibold">
                  Demo Evidence
                </span>
              )}
            </div>

            {isDemo ? (
              <div className="grid md:grid-cols-2 gap-6">
                {/* Suspicious page */}
                <div className="space-y-2 text-center">
                  <div className="text-[10px] font-bold text-zinc-500 uppercase tracking-widest">Suspicious Page Screenshot</div>
                  <div className="rounded-lg overflow-hidden border border-zinc-800 bg-zinc-950 aspect-[4/3] flex items-center justify-center relative group">
                    <img 
                      src={`http://localhost:8000/static/dataset/suspicious/${result.target}/screenshot.png`} 
                      alt="Suspicious Screenshot" 
                      className="w-full h-full object-contain"
                    />
                    <div className="absolute inset-0 bg-red-950/20 border border-red-500/30 pointer-events-none"></div>
                  </div>
                  <div className="text-[10px] text-zinc-400 font-mono select-all truncate">{result.url}</div>
                </div>

                {/* Legitimate reference */}
                <div className="space-y-2 text-center">
                  <div className="text-[10px] font-bold text-zinc-500 uppercase tracking-widest">Legitimate Reference Template</div>
                  <div className="rounded-lg overflow-hidden border border-zinc-800 bg-zinc-950 aspect-[4/3] flex items-center justify-center relative">
                    <img 
                      src={`http://localhost:8000/static/dataset/real/${result.brand_match}/screenshot.png`} 
                      alt="Reference Brand Screenshot" 
                      className="w-full h-full object-contain"
                    />
                    <div className="absolute inset-0 bg-emerald-950/10 border border-emerald-500/20 pointer-events-none"></div>
                  </div>
                  <div className="text-[10px] text-zinc-400 font-mono capitalize">Official {result.brand_match} Page Layout</div>
                </div>
              </div>
            ) : (
              <div className="py-12 border border-dashed border-zinc-800 rounded-lg text-center space-y-2">
                <HelpCircle className="w-8 h-8 text-zinc-600 mx-auto" />
                <div className="text-xs text-zinc-300 font-semibold">Visual evidence restricted in custom URL mode</div>
                <p className="text-[10px] text-zinc-500 max-w-sm mx-auto">
                  Visual evidence will appear when live crawling is enabled. Prototype mode — currently using offline analysis dataset.
                </p>
                {result.note && (
                  <div className="pt-2 text-[10px] text-amber-500/80 font-mono max-w-md mx-auto">
                    {result.note}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
