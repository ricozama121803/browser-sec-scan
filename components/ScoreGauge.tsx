'use client';

interface ScoreGaugeProps {
  score: number;
}

const r = 90;
const circumference = 2 * Math.PI * r;
const arcFraction = 0.75;
const arcLength = circumference * arcFraction;

function scoreColor(score: number): string {
  if (score >= 90) return '#22c55e';
  if (score >= 75) return '#84cc16';
  if (score >= 50) return '#f59e0b';
  return '#ef4444';
}

function scoreLabel(score: number): string {
  if (score >= 90) return 'Excellent';
  if (score >= 75) return 'Good';
  if (score >= 50) return 'Fair';
  return 'Poor';
}

export function ScoreGauge({ score }: ScoreGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const fillLength = arcLength * (clamped / 100);
  const color = scoreColor(clamped);
  const rotation = -225;

  return (
    <div className="flex flex-col items-center">
      <svg width="200" height="200" viewBox="0 0 200 200" aria-label={`Security score: ${clamped} out of 100`}>
        {/* Track */}
        <circle
          cx="100" cy="100" r={r}
          fill="none" stroke="#1e293b" strokeWidth="16"
          strokeDasharray={`${arcLength} ${circumference - arcLength}`}
          strokeLinecap="round"
          transform={`rotate(${rotation} 100 100)`}
        />
        {/* Fill */}
        <circle
          cx="100" cy="100" r={r}
          fill="none" stroke={color} strokeWidth="16"
          strokeDasharray={`${fillLength} ${circumference - fillLength}`}
          strokeLinecap="round"
          transform={`rotate(${rotation} 100 100)`}
          style={{ transition: 'stroke-dasharray 0.8s ease-in-out, stroke 0.4s ease' }}
        />
        <text x="100" y="92" textAnchor="middle" fontSize="42" fontWeight="700" fill={color} fontFamily="system-ui,sans-serif">
          {clamped}
        </text>
        <text x="100" y="114" textAnchor="middle" fontSize="13" fill="#94a3b8" fontFamily="system-ui,sans-serif">
          {scoreLabel(clamped)}
        </text>
        <text x="100" y="132" textAnchor="middle" fontSize="11" fill="#64748b" fontFamily="system-ui,sans-serif">
          Security Score
        </text>
      </svg>
    </div>
  );
}
