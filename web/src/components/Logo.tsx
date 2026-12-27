/** The crow mask. Keep public/favicon.svg in step. */
export function Logo({ size }: { size: number }) {
  const half = (
    <>
      <path
        className="fill-logo-mid"
        d="M20 2C8 5 1 15 2 27c.6 8 4 14 9.500 18C8.500 39 7.500 33 9 27c1-4.500 3-7.500 6-10-2-.5-3.500-1-5-2.500C12 9 15 5 20 2z"
      />
      <path className="fill-logo-dark" d="M20 2C8 5 1 15 2 27c.6 8 4 14 9.500 18C6 38 4 31 5 24 6.200 15 11 7 20 2z" />
      <path className="fill-logo-mid" d="M11.500 28.500c-1 8 1.500 16 9 22.500-2-5-2.500-9-1.500-13.500z" />
      <path className="fill-logo-light" d="M31.300 19 21.500 9.500c.3 3-.5 5.500-3 8L13 22.500l2 5.500 16.300 8z" />
      <path className="fill-logo-mid" d="M15.300 29.500 14.500 33l6 3.500L23.500 41l2.500 9 5.300 12V37.700L26 35.200 24.500 37.500 18.500 34z" />
      <path className="fill-logo-dark" d="M31.300 37.700V62L28.500 46z" />
    </>
  )
  return (
    <svg className="block shrink-0" width={size} height={size} viewBox="0 0 64 64" aria-hidden="true">
      {half}
      <g transform="matrix(-1 0 0 1 64 0)">{half}</g>
    </svg>
  )
}
