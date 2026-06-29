import { ChevronLeft, ChevronRight } from "lucide-react";

type Props = {
  page: number;
  totalPages: number;
  total: number;
  pageSize: number;
  onChange: (page: number) => void;
};

export function Pagination({ page, totalPages, total, pageSize, onChange }: Props) {
  if (totalPages <= 1) return null;

  const start = (page - 1) * pageSize + 1;
  const end   = Math.min(page * pageSize, total);

  return (
    <div className="pagination">
      <button
        className="pageBtn"
        disabled={page <= 1}
        onClick={() => onChange(page - 1)}
        type="button"
      >
        <ChevronLeft size={15} aria-hidden="true" /> Prev
      </button>
      <span className="pageInfo">{start}–{end} / {total}</span>
      <button
        className="pageBtn"
        disabled={page >= totalPages}
        onClick={() => onChange(page + 1)}
        type="button"
      >
        Next <ChevronRight size={15} aria-hidden="true" />
      </button>
    </div>
  );
}
