import React, { useState, useEffect } from 'react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, PieChart, Pie, Cell, LineChart, Line, AreaChart, Area } from 'recharts';
import { Loader, AlertTriangle, ShieldCheck } from 'lucide-react';
import { AnalysisResult } from '../types/analysis';
import { fetchHistory } from '../api/analysisApi';

export default function Analytics() {
  const [history, setHistory] = useState<AnalysisResult[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadData() {
      try {
        const data = await fetchHistory();
        setHistory(data);
      } catch (err) {
        console.error('Failed to load history for charts', err);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  if (loading) {
    return (
      <div className="py-20 flex flex-col justify-center items-center gap-2">
        <Loader className="w-8 h-8 animate-spin text-cyan-400" />
        <div className="text-xs text-zinc-500">Loading security analytics...</div>
      </div>
    );
  }

  // 1. Process Risk Levels distribution (LOW, MEDIUM, HIGH, CRITICAL)
  const levelsCount = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
  history.forEach(item => {
    if (levelsCount[item.risk_level] !== undefined) {
      levelsCount[item.risk_level]++;
    }
  });

  const pieData = [
    { name: 'LOW', value: levelsCount.LOW, color: '#10b981' },
    { name: 'MEDIUM', value: levelsCount.MEDIUM, color: '#f59e0b' },
    { name: 'HIGH', value: levelsCount.HIGH, color: '#f97316' },
    { name: 'CRITICAL', value: levelsCount.CRITICAL, color: '#ef4444' }
  ].filter(d => d.value > 0);

  // 2. Process Brands impersonated frequencies
  const brandFrequency: Record<string, number> = {};
  history.forEach(item => {
    if (item.brand_match && item.brand_match !== 'none') {
      const bName = item.brand_match.toUpperCase();
      brandFrequency[bName] = (brandFrequency[bName] || 0) + 1;
    }
  });

  const barData = Object.entries(brandFrequency).map(([brand, count]) => ({
    brand,
    count
  })).sort((a, b) => b.count - a.count);

  // 3. Process mock timeline of scans (since there's no actual timestamps in the mock json, we map indices or mock days)
  // Let's reverse the history so it looks like chronological progression (oldest to newest)
  const timelineData = [...history].reverse().map((item, index) => ({
    scanNumber: `Scan #${index + 1}`,
    score: item.final_risk_score,
    target: item.target
  }));

  const hasData = history.length > 0;

  return (
    <div className="space-y-6 max-w-5xl mx-auto">
      {/* Title */}
      <div className="flex justify-between items-center">
        <div>
          <h1 className="text-xl font-bold uppercase tracking-widest text-zinc-300">
            Security Analytics Dashboard
          </h1>
          <p className="text-xs text-zinc-500">
            Statistical distribution aggregates computed directly from the local prototype database.
          </p>
        </div>
        <span className="text-[9px] px-2 py-0.5 rounded bg-zinc-900 border border-zinc-800 text-amber-500 font-mono font-semibold uppercase tracking-wider flex items-center gap-1">
          <AlertTriangle className="w-3 h-3" /> Demo Dataset Active
        </span>
      </div>

      {!hasData ? (
        <div className="py-20 text-center space-y-3 border border-dashed border-zinc-800 rounded-lg">
          <ShieldCheck className="w-12 h-12 text-zinc-700 mx-auto" />
          <div className="text-sm text-zinc-400">No Analytics Data Available</div>
          <p className="text-xs text-zinc-500 max-w-sm mx-auto">
            Please run the scanner or select demo cases from the Home page to generate statistical summaries.
          </p>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Charts Row 1 */}
          <div className="grid md:grid-cols-2 gap-6">
            {/* Risk Distribution Chart */}
            <div className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-400">Threat Risk Level Distribution</h3>
              <div className="h-60 flex items-center justify-center">
                {pieData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={pieData}
                        cx="50%"
                        cy="50%"
                        innerRadius={60}
                        outerRadius={80}
                        paddingAngle={5}
                        dataKey="value"
                      >
                        {pieData.map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.color} />
                        ))}
                      </Pie>
                      <Tooltip 
                        contentStyle={{ backgroundColor: '#18181b', border: '1px solid #27272a', borderRadius: '8px' }}
                        itemStyle={{ color: '#f4f4f5', fontSize: '12px' }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="text-xs text-zinc-600">No risk levels categorized.</div>
                )}
              </div>
              <div className="flex justify-center gap-4 text-xs font-mono">
                {pieData.map((d, i) => (
                  <div key={i} className="flex items-center gap-1.5">
                    <div className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: d.color }}></div>
                    <span className="text-zinc-400">{d.name} ({d.value})</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Impersonated Brands Frequency */}
            <div className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-400">Most Frequently Impersonated Brands</h3>
              <div className="h-64">
                {barData.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={barData} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                      <XAxis type="number" stroke="#71717a" fontSize={10} />
                      <YAxis dataKey="brand" type="category" stroke="#71717a" fontSize={10} width={80} />
                      <Tooltip
                        contentStyle={{ backgroundColor: '#18181b', border: '1px solid #27272a', borderRadius: '8px' }}
                        itemStyle={{ color: '#f4f4f5', fontSize: '12px' }}
                      />
                      <Bar dataKey="count" fill="#06b6d4" radius={[0, 4, 4, 0]} barSize={15} />
                    </BarChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-zinc-600">
                    No target brand imitations detected in history.
                  </div>
                )}
              </div>
            </div>
          </div>

          {/* Timeline Chart Row 2 */}
          <div className="p-5 rounded-xl glass-card border border-zinc-800/80 space-y-4">
            <h3 className="text-xs font-bold uppercase tracking-wider text-zinc-400">Threat Detection Timeline (Risk Score Progression)</h3>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timelineData}>
                  <defs>
                    <linearGradient id="colorRisk" cx="0" cy="0" r="1" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.2}/>
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
                  <XAxis dataKey="scanNumber" stroke="#71717a" fontSize={10} />
                  <YAxis stroke="#71717a" fontSize={10} domain={[0, 100]} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#18181b', border: '1px solid #27272a', borderRadius: '8px' }}
                    labelStyle={{ color: '#06b6d4', fontSize: '11px', fontWeight: 'bold' }}
                    itemStyle={{ color: '#f4f4f5', fontSize: '12px' }}
                  />
                  <Area type="monotone" dataKey="score" stroke="#ef4444" strokeWidth={2} fillOpacity={1} fill="url(#colorRisk)" name="Risk Score %" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
