// Header search (like Homarr's spotlight): jump to any page by name.
// Ctrl+K focuses it; arrow keys + Enter choose a result.
import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { IconSearch } from '@tabler/icons-react';
import { NAV_ITEMS } from '../../navigation.js';

export function PageSearch() {
  const navigate = useNavigate();
  const inputRef = useRef(null);
  const [query, setQuery] = useState('');
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    return q ? NAV_ITEMS.filter((i) => i.label.toLowerCase().includes(q)) : NAV_ITEMS;
  }, [query]);

  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const go = (item) => {
    navigate(item.path);
    setQuery('');
    setOpen(false);
    inputRef.current?.blur();
  };

  const onKeyDown = (e) => {
    if (e.key === 'ArrowDown') setActive((a) => Math.min(a + 1, results.length - 1));
    else if (e.key === 'ArrowUp') setActive((a) => Math.max(a - 1, 0));
    else if (e.key === 'Enter' && results[active]) go(results[active]);
    else if (e.key === 'Escape') inputRef.current?.blur();
    else return;
    e.preventDefault();
  };

  return (
    <div className="relative hidden w-full max-w-[400px] md:block">
      <IconSearch size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-dark-2" />
      <input
        ref={inputRef}
        value={query}
        onChange={(e) => {
          setQuery(e.target.value);
          setActive(0);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setTimeout(() => setOpen(false), 120)}
        onKeyDown={onKeyDown}
        placeholder="Search pages"
        aria-label="Search pages"
        className="h-9 w-full rounded-md border border-dark-4 bg-dark-6 pl-9 pr-16 text-sm outline-none
          placeholder:text-dark-3 focus:border-brand-6"
      />
      <kbd className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 rounded border border-dark-4 bg-dark-7 px-1.5 text-[10px] font-semibold text-dark-2">
        Ctrl K
      </kbd>
      {open && (
        <ul className="absolute inset-x-0 top-11 z-50 max-h-80 overflow-auto rounded-lg border border-dark-4 bg-dark-7 p-1 shadow-pop">
          {results.map((item, i) => (
            <li key={item.path}>
              <button
                type="button"
                onMouseDown={() => go(item)}
                onMouseEnter={() => setActive(i)}
                className={`flex w-full items-center gap-3 rounded-md px-3 py-2 text-left text-sm cursor-pointer
                  ${i === active ? 'bg-dark-6 text-white' : 'text-dark-0'}`}
              >
                <item.icon size={18} stroke={1.5} className="text-dark-2" />
                {item.label}
              </button>
            </li>
          ))}
          {!results.length && <li className="px-3 py-2 text-sm text-dark-2">No pages match “{query}”</li>}
        </ul>
      )}
    </div>
  );
}
