// Accessible modal built on the native <dialog> element (focus trap and Esc for free).
import { useEffect, useRef } from 'react';
import { IconX } from '@tabler/icons-react';
import { ActionIcon } from './Button.jsx';

export function Modal({ opened, onClose, title, children, size = 'max-w-md' }) {
  const ref = useRef(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (opened && !dialog.open) {
      dialog.showModal();
      // showModal() focuses the first focusable element (the close button).
      // For forms, the first input is the more useful place to start typing.
      dialog.querySelector('input, select, textarea')?.focus();
    }
    if (!opened && dialog.open) dialog.close();
  }, [opened]);

  return (
    <dialog
      ref={ref}
      onClose={onClose}
      onClick={(e) => e.target === ref.current && onClose()} // click on backdrop
      className={`m-auto w-[calc(100%-2rem)] ${size} rounded-xl border border-dark-4 bg-dark-7 p-0 text-dark-0
        shadow-pop backdrop:bg-black/60 backdrop:backdrop-blur-[2px]`}
    >
      {opened && (
        <div className="p-5">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-base font-semibold">{title}</h2>
            <ActionIcon label="Close" onClick={onClose}>
              <IconX size={18} />
            </ActionIcon>
          </div>
          {children}
        </div>
      )}
    </dialog>
  );
}
