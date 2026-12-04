export function PageSkeleton() {
  return (
    <div className="mx-auto w-full max-w-[1600px] p-6" role="status" aria-busy="true">
      <span className="sr-only">Loading…</span>
      <div className="skeleton h-6 w-52" />
      <div className="skeleton mt-2.5 h-3.5 w-96" />
      <div className="mt-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {Array.from({ length: 4 }).map((_, index) => (
          <div key={index} className="panel p-4">
            <div className="skeleton h-3 w-24" />
            <div className="skeleton mt-3 h-7 w-16" />
          </div>
        ))}
      </div>
      <div className="mt-4 panel p-5">
        <div className="skeleton h-3 w-32" />
        <div className="skeleton mt-4 h-56 w-full" />
      </div>
    </div>
  )
}
