import { cn } from "@/lib/utils";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { AlertTriangle, Shield, Eye, Hash } from "lucide-react";

interface ThreatAlertProps {
  id: string;
  type: "ransomware" | "honeypot" | "hash" | "suspicious";
  severity: "low" | "medium" | "high" | "critical";
  title: string;
  description: string;
  timestamp: string;
  source?: string;
  hash?: string;
}

export function ThreatAlert({ 
  id, 
  type, 
  severity, 
  title, 
  description, 
  timestamp, 
  source,
  hash 
}: ThreatAlertProps) {
  const getSeverityColor = () => {
    switch (severity) {
      case "critical": return "destructive";
      case "high": return "warning";
      case "medium": return "secondary";
      case "low": return "muted";
      default: return "muted";
    }
  };

  const getTypeIcon = () => {
    switch (type) {
      case "ransomware": return <AlertTriangle className="w-4 h-4" />;
      case "honeypot": return <Eye className="w-4 h-4" />;
      case "hash": return <Hash className="w-4 h-4" />;
      case "suspicious": return <Shield className="w-4 h-4" />;
      default: return <AlertTriangle className="w-4 h-4" />;
    }
  };

  return (
    <Card className={cn(
      "p-4 transition-all duration-300 hover:scale-[1.02] bg-gradient-card backdrop-blur-sm",
      severity === "critical" && "border-destructive/50 shadow-danger",
      severity === "high" && "border-warning/50",
    )}>
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-2">
          {getTypeIcon()}
          <h4 className="font-semibold text-sm">{title}</h4>
        </div>
        <Badge variant={getSeverityColor() as any} className="text-xs">
          {severity.toUpperCase()}
        </Badge>
      </div>
      
      <p className="text-sm text-muted-foreground mb-3">{description}</p>
      
      <div className="flex flex-col gap-1 text-xs text-muted-foreground">
        <div className="flex justify-between">
          <span>Time:</span>
          <span>{timestamp}</span>
        </div>
        {source && (
          <div className="flex justify-between">
            <span>Source:</span>
            <span className="font-mono">{source}</span>
          </div>
        )}
        {hash && (
          <div className="flex justify-between">
            <span>SHA-256:</span>
            <span className="font-mono text-primary">{hash.substring(0, 16)}...</span>
          </div>
        )}
      </div>
    </Card>
  );
}