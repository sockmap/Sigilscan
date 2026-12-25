const mask = /(\u2022{4,})/

export function Redacted({ text }: { text: string }) {
  return text.split(mask).map((part, index) =>
    index % 2 === 1 ? (
      <span key={index} className="bg-ink text-transparent select-none">
        {part}
      </span>
    ) : (
      part
    ),
  )
}
