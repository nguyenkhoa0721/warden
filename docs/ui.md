# Web UI rules

One set of components, one theme. A screen is put together from them; it does not style itself.

## Where things live

| Path | Holds |
|---|---|
| `web/src/index.css` | The Tailwind theme: every colour, size, shadow, breakpoint and column layout, for both themes |
| `web/src/ui/` | Components that know nothing about Warden: button, field, table, card, list, dialog, menu, badge |
| `web/src/components/` | Components that do: server meters, approval dialog, lists with search and paging |

The components are shadcn/ui on Base UI, restyled and cut down to what is used. `bunx shadcn@latest add <name>` adds one; it then needs our `cn`, our token names, no `dark:` variants (`light-dark()` in the theme already does that) and no `<style>` element or `style` attribute. Behaviour (focus, keyboard, dialogs, menus) comes from Base UI. Icons come from Lucide. No component may add a `<style>` element: the hub's content security policy refuses it, except on the terminal page.

A page shows lists and state. Creating and editing open in a dialog (`FormDialog`), a setting is one row (`Setting`) with its current value and a button, and a table row with more than two actions puts them in a `⋯` menu.

## Styling

Utility classes on the elements; `index.css` is the only stylesheet. Variants are `cva` in the component, and `cn` (`lib/cn.ts`) joins classes.

`bun run check` in `web/` lints, type checks and checks the format; `bun run format` formats. `@shadcn/lint` refuses:

- a colour or a value that is not in the theme: add it to `index.css` instead;
- a class Tailwind does not know, or one built from parts at run time;
- a `style` attribute: a length that changes is an SVG attribute, or is set through a ref;
- restyling a component of `ui/` from outside: only layout classes pass. Give the component a prop.

## Rules

- **Lists** use `List` (`components/table.tsx`): search and filters on top, one row per record, the row opens the record. Short sets inside a card use `Rows` (`ui/list.tsx`).
- **Page actions** go in the top bar (`PageTitle`). The one main action is `primary`; there is at most one per view.
- **Row actions** are a small button, or a `Menu` when there are more than two.
- **Destructive actions** use `danger`, and sit in a `Card` marked `danger` where they have their own place.
- **State** is a `Badge` or an icon with words. Colour alone never says it.
- **Views of one thing** are `Tabs` (each with an address). A filter or a range is `Segmented` or `Choice`.
- **Nothing to show** is `Empty`; something to act on is `Callout`.
- **Charts** share one component on Recharts: percentages are drawn from 0 to 100, the pointer reads every chart at the same moment, and changes are dashed lines.
