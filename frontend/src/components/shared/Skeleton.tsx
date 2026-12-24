interface Props {
  width?: string;
  height?: string;
  rounded?: "sm" | "md" | "lg" | "full";
  className?: string;
}

const RADIUS: Record<string, string> = {
  sm: "rounded",
  md: "rounded-lg",
  lg: "rounded-xl",
  full: "rounded-full",
};

export default function Skeleton({
  width = "100%",
  height = "1rem",
  rounded = "md",
  className = "",
}: Props) {
  return (
    <div
      className={`skeleton ${RADIUS[rounded]} ${className}`}
      style={{ width, height }}
    />
  );
}
