import { QueryClientProvider } from '@tanstack/react-query';
import type { PropsWithChildren } from 'react';
import { BrowserRouter, MemoryRouter } from 'react-router-dom';
import { queryClient } from './api/queryClient';
import { SSEProvider } from './contexts/SSEContext';
import { ThemeProvider } from './contexts/ThemeContext';
import { ToastProvider } from './contexts/ToastContext';
import { Toaster } from './components/ui/Toaster';
import { AppLayout } from './components/layout/AppLayout';

function PreviewRouter({ children }: PropsWithChildren) {
  return <MemoryRouter initialEntries={['/findings']}>{children}</MemoryRouter>;
}

const Router =
  import.meta.env.MODE === 'pr-preview' ? PreviewRouter : BrowserRouter;

export function App() {
  return (
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <ToastProvider>
          <SSEProvider>
            <Router>
              <AppLayout />
              <Toaster />
            </Router>
          </SSEProvider>
        </ToastProvider>
      </QueryClientProvider>
    </ThemeProvider>
  );
}
