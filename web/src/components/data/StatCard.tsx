/**
 * StatCard — Metric display card with icon, value, trend indicator.
 */
import React from 'react';
import { TrendingUp, TrendingDown, Minus } from 'lucide-react';

export interface StatCardProps {
  icon: React.ReactNode;
  label: string;
  value: string | number;
  trend?: number; // percentage change; positive = up, negative = down
  trendLabel?: string;
  color?: string; // tailwind text-color class
  className?: string;
}

export const StatCard: React.FC<StatCardProps> = ({
  icon,
  label,
  value,
  trend,
  trendLabel,
  color = 'text-blue-700',
  className = '',
}) => {
  const trendIcon =
    trend === undefined || trend === 0 ? (
      <Minus size={12} className="text-slate-500" />
    ) : trend > 0 ? (
      <TrendingUp size={12} className="text-red-700" />
    ) : (
      <TrendingDown size={12} className="text-green-700" />
    );

  const trendColor =
    trend === undefined || trend === 0
      ? 'text-slate-500'
      : trend > 0
        ? 'text-red-700'
        : 'text-green-700';

  return (
    <div
      className={`rounded-lg border border-slate-200 bg-white shadow-sm p-4 flex flex-col gap-2 ${className}`}
    >
      <div className="flex items-center justify-between">
        <span className={`${color}`}>{icon}</span>
        {trend !== undefined && (
          <span className={`flex items-center gap-1 text-[10px] ${trendColor}`}>
            {trendIcon}
            {Math.abs(trend).toFixed(1)}%
            {trendLabel && <span className="text-slate-500 ml-0.5">{trendLabel}</span>}
          </span>
        )}
      </div>
      <p className="text-2xl font-bold text-slate-800 font-mono">{value}</p>
      <p className="text-xs text-slate-500">{label}</p>
    </div>
  );
};

export default StatCard;
