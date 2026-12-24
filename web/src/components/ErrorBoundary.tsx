import { Component, type ReactNode } from 'react';
import { Button, Empty } from './ui';

/** Contains a rendering failure to the page it happened on. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Empty
        title="This page could not be displayed"
        action={
          <Button variant="primary" onClick={() => window.location.reload()}>
            Reload the page
          </Button>
        }
      >
        An unexpected error stopped it from rendering. The details are in the browser console. Your backups and scan results are not
        affected.
      </Empty>
    );
  }
}
