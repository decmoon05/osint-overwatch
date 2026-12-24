import { PieChart, Pie, Cell } from "recharts";
import { useEffect, useState } from "react";

interface Props {
  score: number;
  grade: string;
}

function gradeColor(grade: string): string {
  switch (grade) {
    case "CRITICAL": return "var(--color-critical)";
    case "HIGH": return "var(--color-high)";
    case "MEDIUM": return "var(--color-medium)";
    default: return "var(--color-low)";
  }
}

export default function SecurityScoreGauge({ score, grade }: Props) {
  const color = gradeColor(grade);
  const [displayScore, setDisplayScore] = useState(0);

  // Count-up animation
  useEffect(() => {
    let frame: number;
    const start = performance.now();
    const duration = 800;
    const animate = (now: number) => {
      const progress = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3); // easeOutCubic
      setDisplayScore(Math.round(eased * score));
      if (progress < 1) frame = requestAnimationFrame(animate);
    };
    frame = requestAnimationFrame(animate);
    return () => cancelAnimationFrame(frame);
  }, [score]);

  const data = [
    { value: score },
    { value: 100 - score },
  ];

  return (
    <div
      className="p-5 flex flex-col items-center justify-center ghost-border"
      style={{
        background: "var(--color-surface)",
      }}
    >
      <span className="metric-label mb-3">SYSTEM HEALTH</span>
      <div
        className="relative"
        style={{
          filter: `drop-shadow(0 0 12px color-mix(in srgb, ${color} 30%, transparent))`,
        }}
      >
        <PieChart width={140} height={140}>
          <Pie
            data={data}
            cx={70}
            cy={70}
            innerRadius={48}
            outerRadius={62}
            startAngle={90}
            endAngle={-270}
            dataKey="value"
            stroke="none"
          >
            <Cell fill={color} />
            <Cell fill="var(--color-surface-active)" />
          </Pie>
        </PieChart>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span
            className="metric-value text-3xl"
            style={{ color }}
          >
            {displayScore}
          </span>
          <span className="metric-label" style={{ fontSize: "0.5625rem" }}>
            / 100
          </span>
        </div>
      </div>
    </div>
  );
}
