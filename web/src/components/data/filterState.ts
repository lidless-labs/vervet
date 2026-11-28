import type { FilterState } from '../../types';

export const defaultFilterState: FilterState = {
  search: '',
  severity: [],
  dateRange: { start: null, end: null },
  sourceIPs: [],
  destIPs: [],
  mitreTechniques: [],
  minScore: 0,
  maxScore: 100,
};
