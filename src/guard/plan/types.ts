export type PlanGuardConfig = {
  block_full_table_scan: boolean;
  full_scan_min_rows: number;
  max_estimated_rows: number | null;
  max_plan_cost: number | null;
  require_fk_indexes: boolean;
};

export type PlanSummary = {
  scan_type: string;
  index_used: string | null;
  estimated_rows: number | null;
  total_cost: number | null;
};

export type PlanVerdict = {
  deny: { code: string; reason: string } | null;
  summary: PlanSummary | null;
};

export const DEFAULT_FULL_SCAN_MIN_ROWS = 1000;

export function planGuardActive(config: PlanGuardConfig | undefined): config is PlanGuardConfig {
  return !!config && (
    config.block_full_table_scan ||
    config.require_fk_indexes ||
    config.max_estimated_rows != null ||
    config.max_plan_cost != null
  );
}

export function mergePlanGuards(configs: PlanGuardConfig[]): PlanGuardConfig | undefined {
  if (configs.length === 0) return undefined;
  return {
    block_full_table_scan: configs.some((item) => item.block_full_table_scan),
    full_scan_min_rows: Math.min(...configs.map((item) => item.full_scan_min_rows)),
    max_estimated_rows: configs.reduce<number | null>((min, item) => {
      if (item.max_estimated_rows == null) return min;
      return min == null ? item.max_estimated_rows : Math.min(min, item.max_estimated_rows);
    }, null),
    max_plan_cost: configs.reduce<number | null>((min, item) => {
      if (item.max_plan_cost == null) return min;
      return min == null ? item.max_plan_cost : Math.min(min, item.max_plan_cost);
    }, null),
    require_fk_indexes: configs.some((item) => item.require_fk_indexes),
  };
}
