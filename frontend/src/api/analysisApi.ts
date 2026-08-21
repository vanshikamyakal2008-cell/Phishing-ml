import { AnalysisResult } from '../types/analysis';

const API_BASE_URL = 'http://localhost:8000';

export async function fetchHistory(): Promise<AnalysisResult[]> {
  try {
    const response = await fetch(`${API_BASE_URL}/api/results`);
    if (!response.ok) {
      throw new Error(`Failed to fetch history: ${response.statusText}`);
    }
    return await response.json();
  } catch (error) {
    console.error('Error fetching scan history:', error);
    throw error;
  }
}

export async function runAnalysis(url: string): Promise<AnalysisResult> {
  try {
    const response = await fetch(`${API_BASE_URL}/api/analyze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url }),
    });
    
    if (!response.ok) {
      const errorData = await response.json().catch(() => ({ detail: 'Unknown error' }));
      throw new Error(errorData.detail || `Analysis failed: ${response.statusText}`);
    }
    
    return await response.json();
  } catch (error) {
    console.error('Error running analysis:', error);
    throw error;
  }
}
