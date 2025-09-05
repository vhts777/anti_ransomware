import { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { Card } from "@/components/ui/card";

interface StatCardProps {
  title: string;
  value: string | number;
  icon: ReactNode;
  trend?: {
    value: number;
    isPositive: boolean;
  };
  variant?: "default" | "danger" | "success" | "warning";
  className?: string;
}

export function StatCard({ 
  title, 
  value, 
  icon, 
  trend, 
  variant = "default",
  className 
}: StatCardProps) {
  const getVariantStyles = () => {
    switch (variant) {
      case "danger":
        return "border-destructive/20 bg-gradient-danger shadow-danger";
      case "success":
        return "border-success/20 bg-secondary/10 shadow-success";
      case "warning":
        return "border-warning/20 bg-warning/10";
      default:
        return "border-primary/20 bg-gradient-card shadow-cyber";
    }
  };

  return (
    <Card className={cn(
      "p-6 backdrop-blur-sm transition-all duration-300 hover:scale-105",
      getVariantStyles(),
      className
    )}>
      <div className="flex items-center justify-between">
        <div>
          <p className="text-sm font-medium text-muted-foreground">{title}</p>
          <p className="text-3xl font-bold mt-2">{value}</p>
          {trend && (
            <div className={cn(
              "flex items-center mt-2 text-sm",
              trend.isPositive ? "text-success" : "text-destructive"
            )}>
              <span>{trend.isPositive ? "↑" : "↓"} {Math.abs(trend.value)}%</span>
            </div>
          )}
        </div>
        <div className="text-primary/70 text-2xl">
          {icon}
        </div>
      </div>
    </Card>
  );
}