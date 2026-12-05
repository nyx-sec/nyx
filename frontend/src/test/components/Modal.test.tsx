import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { Modal } from '@/components/ui/Modal';

it('moves focus between active controls when the modal contains inert groups', async () => {
  const user = userEvent.setup();
  render(
    <Modal open onClose={vi.fn()}>
      <div inert>
        <button>Unavailable first action</button>
      </div>
      <button>Cancel</button>
      <button>Save</button>
      <div inert>
        <button>Unavailable last action</button>
      </div>
    </Modal>,
  );

  const cancel = screen.getByRole('button', { name: 'Cancel' });
  const save = screen.getByRole('button', { name: 'Save' });
  expect(cancel).toHaveFocus();
  await user.tab({ shift: true });
  expect(save).toHaveFocus();
  await user.tab();
  expect(cancel).toHaveFocus();
});
