import { Component } from 'react'

// One panel that cannot render must not take the whole workspace with it.
// Remount it (change `key`) to clear the error after moving to another view.
export default class ErrorBoundary extends Component {
  state = { error: null }
  static getDerivedStateFromError(error) { return { error } }
  render() {
    if (!this.state.error) return this.props.children
    return <section className="panel" role="alert">
      <h2>This view could not be displayed</h2>
      <p>Your saved work is not affected. Try again, or open another section.</p>
      <p className="muted">Details: {this.state.error.message}</p>
      <button type="button" onClick={() => this.setState({ error: null })}>Try again</button>
    </section>
  }
}
