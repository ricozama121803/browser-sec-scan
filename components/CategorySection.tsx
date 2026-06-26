'use client';
import { FindingRow } from './FindingRow';
import type { ScanResult } from '@/types/scan';

interface CategorySectionProps {
  title: string;
  icon: string;
  results: ScanResult[];
}

function categoryScore(results: ScanResult[]): number {
  const scorable = results.filter(r => r.status !== 'info');
  const totalWeight = scorable.reduce((s, r) => s + r.weight, 0);
  if (totalWeight === 0) return 100;
  return Math.round(scorable.reduce((s, r) => s + r.score * r.weight, 0) / totalWeight);
}

const scoreTextColor = (s: number) =>
  s >= 90 ? 'text-green-400' : s >= 75 ? 'text-lime-400' : s >= 50 ? 'text-amber-400' : 'text-red-400';

export function CategorySection({ title, icon, results }: CategorySectionProps) {
  if (results.length === 0) return null;

  const score = categoryScore(results);
  const fails = results.filter(r => r.status === 'fail').length;
  const warns = results.filter(r => r.status === 'warn').length;

  return (
    <section className="mb-8">
      <div className="flex items-center justify-between mb-3">
        <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
          <span>{icon}</span>
          {title}
          <span className="text-xs text-slate-500 font-normal">({results.length} check{results.length !== 1 ? 's' : ''})</span>
        </h2>
        <div className="flex items-center gap-3">
          {fails > 0 && <span className="text-xs text-red-400">{fails} fail</span>}
          {warns > 0 && <span className="text-xs text-amber-400">{warns} warn</span>}
          <span className={`text-sm font-bold ${scoreTextColor(score)}`}>{score}/100</span>
        </div>
      </div>

      <div>
        {results.map(r => <FindingRow key={r.id} result={r} />)}
      </div>
    </section>
  );
}
