export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface AnalyzerResult {
  similarity_score?: number;
  url_risk?: number;
  best_match_brand?: string;
  all_similarities?: Record<string, number>;
  suspicious_stats?: Record<string, number>;
}

export interface AnalysisResult {
  target: string;
  url: string;
  brand_match: string;
  html_similarity: number;
  visual_similarity: number;
  url_risk: number;
  final_risk_score: number;
  risk_level: RiskLevel;
  analysis_status: 'completed' | 'failed' | 'processing';
  triggered_signals?: string[];
  is_demo_case?: boolean;
  note?: string;
}

export interface BrandMatch {
  brand: string;
  html_similarity: number;
  visual_similarity: number;
  combined_similarity: number;
}
